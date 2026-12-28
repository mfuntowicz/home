//! UniFi Protect read-only client.
//!
//! The transport wrapper owns the API key and binds every request to the
//! configured TLS certificate pin. Only the bootstrap and bounded event-list
//! GET endpoints are used. No command, video, image or write path exists.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const setup = @import("setup.zig");

pub const supported_kinds = codec.supported_kinds;

/// Owns one instance's pinned peer and API credential. The caller-facing
/// request must be an unbound GET with an empty body and no caller headers or
/// peers; the wrapper supplies the only headers and TLS identity that can be
/// sent to the host transport.
pub const PinnedTransport = struct {
    allocator: std.mem.Allocator,
    base: h.Transport,
    endpoint: []u8 = &.{},
    external_id: []u8 = &.{},
    port: u16 = codec.default_port,
    certificate_sha256: [64]u8 = undefined,
    api_key: []u8 = &.{},
    closed: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        base: h.Transport,
        endpoint: []const u8,
        external_id: []const u8,
        port: u16,
        certificate_sha256: [64]u8,
        api_key: []const u8,
    ) h.DriverError!PinnedTransport {
        if (!h.lan_address.validEndpoint(endpoint) or !codec.validPort(port)) return error.InvalidConfig;
        if (!codec.validNvrId(external_id) or !setup.validCanonicalPin(&certificate_sha256) or !setup.validApiKey(api_key)) return error.InvalidConfig;
        var result = PinnedTransport{
            .allocator = allocator,
            .base = base,
            .port = port,
            .certificate_sha256 = certificate_sha256,
        };
        errdefer result.deinit();
        result.endpoint = try allocator.dupe(u8, endpoint);
        result.external_id = try allocator.dupe(u8, external_id);
        result.api_key = try allocator.dupe(u8, api_key);
        return result;
    }

    pub fn deinit(self: *PinnedTransport) void {
        if (self.closed) return;
        self.closed = true;
        if (self.api_key.len != 0) {
            @memset(@as([]volatile u8, self.api_key), 0);
            self.allocator.free(self.api_key);
        }
        self.api_key = &.{};
        @memset(self.certificate_sha256[0..], 0);
        if (self.endpoint.len != 0) self.allocator.free(self.endpoint);
        if (self.external_id.len != 0) self.allocator.free(self.external_id);
        self.endpoint = &.{};
        self.external_id = &.{};
    }

    pub fn send(self: *const PinnedTransport, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        if (self.closed) return error.Cancelled;
        if (request.body.len != 0) return error.InvalidConfig;
        if (request.headers.len != 0 or request.tls_peer != null or request.http_peer != null) return error.InvalidConfig;
        if (self.api_key.len == 0) return error.InvalidConfig;

        response.* = try setup.sendPinned(self.base, self.endpoint, self.port, &self.certificate_sha256, self.api_key, request.key, request.timeout_ms);
    }
};

const max_seen_events = 2 * codec.max_events;

const StoredId = struct {
    bytes: [@max(codec.max_camera_id_len, codec.max_vendor_event_id_len)]u8,
    len: u8,

    fn set(self: *StoredId, id: []const u8) void {
        @memcpy(self.bytes[0..id.len], id);
        self.len = @intCast(id.len);
    }

    fn slice(self: *const StoredId) []const u8 {
        return self.bytes[0..self.len];
    }
};

const SeenRing = struct {
    const Entry = struct {
        id: StoredId,
        camera: StoredId,
        kind: codec.EventKind,
        start: ?i64,
        end: ?i64,

        fn event(self: *const Entry) codec.Event {
            return .{ .id = self.id.slice(), .camera_id = self.camera.slice(), .kind = self.kind, .start = self.start, .end = self.end };
        }
    };

    entries: [max_seen_events]Entry = undefined,
    count: usize = 0,
    next: usize = 0,

    fn indexOf(self: *const SeenRing, id: []const u8) ?usize {
        for (self.entries[0..self.count], 0..) |*entry, index| {
            if (std.mem.eql(u8, entry.id.slice(), id)) return index;
        }
        return null;
    }

    fn overlaps(self: *const SeenRing, events: []const codec.Event) bool {
        for (events) |event| {
            if (self.indexOf(event.id) != null) return true;
        }
        return false;
    }

    fn remember(self: *SeenRing, event: codec.Event, prior: ?usize, retained: *const [max_seen_events]bool) void {
        const index = prior orelse blk: {
            // A full current window fits. Do not evict an overlapping ID or
            // the completion of a long-running event while committing it.
            while (retained[self.next]) self.next = (self.next + 1) % max_seen_events;
            const insertion = self.next;
            self.next = (self.next + 1) % max_seen_events;
            if (self.count < max_seen_events) self.count += 1;
            break :blk insertion;
        };
        const entry = &self.entries[index];
        entry.id.set(event.id);
        entry.camera.set(event.camera_id);
        entry.kind = event.kind;
        entry.start = event.start;
        entry.end = event.end;
    }
};

const Motion = struct {
    active: bool = false,
    known: bool = false,
    changed_at: ?i64 = null,
    started_at: i64 = 0,

    fn apply(self: *Motion, event: codec.Event) void {
        const time = event.effectiveTime().?;
        const start = event.start.?;
        if (self.changed_at) |prior| {
            if (time < prior) return;
            if (time == prior and (start < self.started_at or
                (start == self.started_at and !self.active and event.end == null))) return;
        }
        self.changed_at = time;
        self.started_at = start;
        self.active = event.end == null;
        self.known = true;
    }
};

const CameraReading = struct {
    device_id: []const u8,
    status: codec.DeviceStatus,
    recording: codec.RecordingState,
    motion: Motion,
};

const MotionTracker = struct {
    const Slot = struct { id: StoredId, motion: Motion };
    slots: [codec.max_cameras]Slot = undefined,
    count: usize = 0,

    fn find(self: *const MotionTracker, id: []const u8) ?Motion {
        for (self.slots[0..self.count]) |*slot| {
            if (std.mem.eql(u8, slot.id.slice(), id)) return slot.motion;
        }
        return null;
    }

    fn commit(self: *MotionTracker, cameras: []const codec.Camera, readings: []const CameraReading) void {
        self.count = cameras.len;
        for (self.slots[0..self.count], cameras, readings) |*slot, camera, reading| {
            slot.id.set(camera.vendor_id);
            slot.motion = reading.motion;
        }
    }
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    transport: PinnedTransport,
    clock: *const h.Clock,
    live_clock: ?h.io.Clock,
    cancellation: *h.Cancellation,
    logger: h.Logger,
    auth_failed: bool = false,
    closed: bool = false,
    events_baselined: bool = false,
    seen: SeenRing = .{},
    motion: MotionTracker = .{},

    pub fn open(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Client {
        try ctx.checkCancelled();
        var parsed = try setup.parseConfig(ctx.allocator, config);
        defer parsed.deinit();

        const secret_ref = config.secret orelse return error.InvalidConfig;
        const credential = ctx.secret(secret_ref) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Cancelled => return error.Cancelled,
            else => return error.Unauthorized,
        };
        if (!setup.validApiKey(credential)) return error.Unauthorized;
        try ctx.checkCancelled();

        var transport = try PinnedTransport.init(
            ctx.allocator,
            ctx.transport,
            parsed.endpoint,
            parsed.external_id,
            parsed.port,
            parsed.certificate_sha256,
            credential,
        );
        errdefer transport.deinit();
        var client = Client{
            .allocator = ctx.allocator,
            .transport = transport,
            .clock = ctx.clock,
            .live_clock = if (ctx.io) |io| io.clock else null,
            .cancellation = ctx.cancellation,
            .logger = ctx.logger,
        };
        var scratch = std.heap.ArenaAllocator.init(ctx.allocator);
        defer scratch.deinit();
        const body = try client.getBody(codec.path_bootstrap, client.deadline());
        const nvr_id = try codec.parseIdentity(scratch.allocator(), body);
        if (!std.mem.eql(u8, nvr_id, parsed.external_id)) return error.Unauthorized;
        try ctx.checkCancelled();
        return client;
    }

    pub fn close(self: *Client) void {
        if (self.closed) return;
        self.closed = true;
        self.auth_failed = false;
        self.transport.deinit();
    }

    fn precheck(self: *const Client) h.DriverError!void {
        if (self.closed) return error.Cancelled;
        try self.cancellation.check();
        if (self.auth_failed) return error.Unauthorized;
    }

    fn failAuth(self: *Client) h.DriverError {
        if (!self.auth_failed) {
            self.auth_failed = true;
            self.logger.warn("UniFi Protect authentication failed; local reauthentication required", .{});
        }
        return error.Unauthorized;
    }

    fn mapResponseStatus(self: *Client, status: u16) h.DriverError!void {
        if (status >= 200 and status < 300) return;
        if (status == 401 or status == 403) return self.failAuth();
        if (status == 408) return error.Timeout;
        if (status >= 500) return error.Offline;
        return error.InvalidResponse;
    }

    fn now(self: *const Client) u64 {
        return if (self.live_clock) |clock| clock.nowMs() else self.clock.mono_ms;
    }

    fn deadline(self: *const Client) u64 {
        return self.now() +| codec.default_http_timeout_ms;
    }

    fn remaining(self: *const Client, until: u64) h.DriverError!u32 {
        const ms = until -| self.now();
        if (ms == 0) return error.Timeout;
        return @intCast(@min(ms, codec.default_http_timeout_ms));
    }

    fn sendRaw(self: *Client, key: []const u8, until: u64) h.DriverError!h.TransportResponse {
        try self.precheck();
        var response: h.TransportResponse = undefined;
        // A transport Unauthorized is a recoverable TLS/peer failure, not
        // evidence that the controller rejected the API key.
        try self.transport.send(.{ .key = key, .timeout_ms = try self.remaining(until) }, &response);
        try self.cancellation.check();
        _ = try self.remaining(until);
        return response;
    }

    fn getBody(self: *Client, key: []const u8, until: u64) h.DriverError![]const u8 {
        const response = try self.sendRaw(key, until);
        try self.mapResponseStatus(response.status);
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;
        return response.body;
    }

    fn readBootstrap(self: *Client, arena: std.mem.Allocator, until: u64) h.DriverError!codec.Bootstrap {
        const body = try self.getBody(codec.path_bootstrap, until);
        const snapshot = try codec.parseBootstrap(arena, try arena.dupe(u8, body));
        if (!std.mem.eql(u8, snapshot.nvr_id, self.transport.external_id)) return error.Unauthorized;
        return snapshot;
    }

    fn getEventsBody(self: *Client, key: []const u8, until: u64) h.DriverError!?[]const u8 {
        const response = self.sendRaw(key, until) catch |err| switch (err) {
            error.Unsupported => return null,
            else => return err,
        };
        if (response.status == 404 or response.status == 405) return null;
        try self.mapResponseStatus(response.status);
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;
        return response.body;
    }

    const EventWindow = struct {
        events: []const codec.Event,
        full: bool,
        gap: bool = false,
    };

    fn readEvents(self: *Client, arena: std.mem.Allocator, until: u64) h.DriverError!?EventWindow {
        const body = try self.getEventsBody(codec.path_events, until) orelse return null;
        const recent = try codec.parseEvents(arena, body);
        if (!self.events_baselined or !recent.full or self.seen.overlaps(recent.events)) {
            return .{ .events = recent.events, .full = recent.full };
        }
        // Retain the first page's identifiers only when a second send
        // would invalidate the borrowed response.
        for (recent.events) |*event| {
            event.id = try arena.dupe(u8, event.id);
            event.camera_id = try arena.dupe(u8, event.camera_id);
        }
        const older_body = try self.getEventsBody(codec.path_older_events, until) orelse
            return .{ .events = recent.events, .full = true, .gap = true };
        const older = try codec.parseEvents(arena, older_body);
        return .{
            .events = try codec.mergePages(arena, recent, older),
            .full = older.full,
            .gap = (older.full or self.seen.count != 0) and !self.seen.overlaps(older.events),
        };
    }

    fn formatDeviceId(buffer: []u8, vendor_id: []const u8) h.DriverError![]const u8 {
        return std.fmt.bufPrint(buffer, "camera:{s}", .{vendor_id}) catch return error.InvalidResponse;
    }

    fn capabilityKey(device_id: []const u8, endpoint: []const u8, kind: h.Kind) h.Key {
        return .{ .external_device = device_id, .endpoint = endpoint, .kind = kind };
    }

    fn stageCapability(inventory: *h.Inventory, device_id: []const u8, endpoint: []const u8, kind: h.Kind) h.DriverError!void {
        const descriptor = h.descriptor(kind);
        h.ensureCanonical(descriptor) catch return error.InvalidResponse;
        try inventory.capability(capabilityKey(device_id, endpoint, kind), descriptor);
    }

    fn stageCameraCapabilities(inventory: *h.Inventory, device_id: []const u8) h.DriverError!void {
        try stageCapability(inventory, device_id, codec.capability_endpoint, .device_status);
        try stageCapability(inventory, device_id, codec.capability_endpoint, .recording_state);
        try stageCapability(inventory, device_id, codec.capability_endpoint, .motion);
        // Both event endpoints are staged so the host can resolve the two
        // transient event keys emitted below. Doorbell/ring is doorbell;
        // motion transitions use the motion event endpoint.
        try stageCapability(inventory, device_id, codec.doorbell_event_endpoint, .event);
        try stageCapability(inventory, device_id, codec.motion_event_endpoint, .event);
    }

    pub fn enumerate(self: *Client, inventory: *h.Inventory) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const snapshot = try self.readBootstrap(arena, self.deadline());
        try self.precheck();

        for (snapshot.cameras) |camera| {
            try self.precheck();
            var device_buffer: [codec.max_camera_id_len + 7]u8 = undefined;
            const device_id = try formatDeviceId(&device_buffer, camera.vendor_id);
            try inventory.device(device_id, camera.displayName());
            try stageCameraCapabilities(inventory, device_id);
        }
    }

    fn prepareCameras(self: *const Client, arena: std.mem.Allocator, snapshot: codec.Bootstrap, batch: ?EventWindow) h.DriverError![]CameraReading {
        const readings = try arena.alloc(CameraReading, snapshot.cameras.len);
        for (snapshot.cameras, readings) |camera, *reading| {
            const prior = self.motion.find(camera.vendor_id);
            var motion = prior orelse Motion{};
            if (batch) |window| {
                if (!self.events_baselined or prior == null) motion.known = !window.full;
                // A missing completion cannot be interpreted as continuing
                // motion once the active record leaves a bounded window.
                if (window.gap or (window.full and motion.active)) motion.known = false;
            } else {
                motion.known = false;
            }
            var buffer: [codec.max_camera_id_len + 7]u8 = undefined;
            reading.* = .{
                .device_id = try arena.dupe(u8, try formatDeviceId(&buffer, camera.vendor_id)),
                .status = codec.deviceStatus(camera),
                .recording = codec.recordingState(camera),
                .motion = motion,
            };
        }
        return readings;
    }

    fn observe(self: *Client, out: *h.Sink, id: []const u8, kind: h.Kind, value: h.Value, quality: h.Quality, utc_ms: u64) h.DriverError!void {
        try self.cancellation.check();
        try out.observe(capabilityKey(id, codec.capability_endpoint, kind), value, quality, utc_ms);
    }

    pub fn refresh(self: *Client, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        const until = self.deadline();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const snapshot = try self.readBootstrap(arena, until);
        const batch = try self.readEvents(arena, until);
        try self.precheck();
        const readings = try self.prepareCameras(arena, snapshot, batch);
        const Pending = struct { event: *const codec.Event, target: ?usize, prior: ?usize };
        var pending: std.ArrayList(Pending) = .empty;
        var retained: [max_seen_events]bool = @splat(false);
        var unresolved = false;
        if (batch) |window| {
            for (window.events) |*event| {
                const prior_index = self.seen.indexOf(event.id);
                const prior = if (prior_index) |index| blk: {
                    retained[index] = true;
                    break :blk self.seen.entries[index].event();
                } else null;
                const changed = if (prior) |previous| try event.advances(previous) else true;
                const target = if (event.kind == .unsupported) null else snapshot.cameraIndex(event.camera_id);
                if (event.kind != .unsupported and target == null) {
                    unresolved = true;
                    continue;
                }
                // Apply the sorted baseline too, but never emit initial edges.
                // A repeated current version can re-establish quality after an
                // outage; a stale open version cannot undo a known completion.
                if (event.kind == .motion and !(prior != null and prior.?.end != null and event.end == null)) {
                    readings[target.?].motion.apply(event.*);
                }
                if (self.events_baselined and changed and target != null and out.event_fn == null) return error.Unsupported;
                if (changed) try pending.append(arena, .{ .event = event, .target = target, .prior = prior_index });
            }
        }
        for (readings) |*reading| {
            if (reading.status != .online) reading.motion.known = false;
        }
        _ = try self.remaining(until);
        try self.precheck();
        const utc_ms = self.clock.utc_ms;
        for (readings) |reading| {
            try self.observe(out, reading.device_id, .device_status, .{ .symbol = reading.status.symbol() }, .confirmed, utc_ms);
            try self.observe(out, reading.device_id, .recording_state, .{ .symbol = reading.recording.symbol() }, .confirmed, utc_ms);
            const quality: h.Quality = if (batch == null or reading.status != .online)
                .unavailable
            else if (reading.motion.known)
                .confirmed
            else
                .unknown;
            try self.observe(out, reading.device_id, .motion, .{ .boolean = reading.motion.active }, quality, utc_ms);
        }
        if (self.events_baselined) {
            for (pending.items) |item| {
                const index = item.target orelse continue;
                const endpoint: []const u8 = if (item.event.kind == .motion) codec.motion_event_endpoint else codec.doorbell_event_endpoint;
                try self.cancellation.check();
                try out.event(capabilityKey(readings[index].device_id, endpoint, .event), .{ .trigger = {} }, item.event.id);
            }
        }
        try self.cancellation.check();
        // No driver state changes before every host callback has succeeded.
        self.motion.commit(snapshot.cameras, readings);
        if (batch) |window| {
            for (pending.items) |item| self.seen.remember(item.event.*, item.prior, &retained);
            self.events_baselined = true;
            if (window.gap) self.logger.warn("UniFi Protect event gap: bounded pages lost overlap", .{});
            if (unresolved) self.logger.warn("UniFi Protect event gap: unresolved camera", .{});
        }
    }
};

// Test-only helpers. The production driver never imports fixtures on a hot
// path; these helpers are referenced only from embedded test blocks.
const TestSupport = struct {
    const fx = @import("fixtures.zig");

    fn open(harness: *fx.Harness) !Client {
        try harness.putSecret();
        try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
        return Client.open(&harness.context, fx.localConfig(fx.settings));
    }

    fn pinArray() [64]u8 {
        var pin: [64]u8 = undefined;
        @memcpy(pin[0..], fx.certificate_sha256);
        return pin;
    }

    fn scriptRefresh(transport: *fx.FakeTransport, bootstrap_body: []const u8, events_status: u16, events_body: []const u8) !void {
        transport.clearReplies();
        try transport.script(codec.path_bootstrap, 200, bootstrap_body);
        try transport.script(codec.path_events, events_status, events_body);
    }

    fn latestObservation(sink: *const fx.RecordingSink, device: []const u8, kind: h.Kind) ?fx.Observation {
        var index = sink.observations.items.len;
        while (index > 0) {
            index -= 1;
            const observation = sink.observations.items[index];
            if (std.mem.eql(u8, observation.external_device, device) and observation.kind == kind) return observation;
        }
        return null;
    }

    fn expectPinnedRequests(transport: *const fx.FakeTransport) !void {
        for (transport.requests.items) |request| {
            try std.testing.expect(std.mem.startsWith(u8, request.key, "GET "));
            try std.testing.expect(codec.isAllowedGetKey(request.key));
            try std.testing.expectEqual(@as(usize, 0), request.body.len);
            try std.testing.expect(!request.has_http_peer);
            const peer = request.tls_peer orelse return error.MissingPinnedPeer;
            try std.testing.expectEqualStrings(transport.expected_endpoint, peer.endpoint);
            try std.testing.expectEqual(transport.expected_port, peer.port);
            try std.testing.expectEqualStrings(transport.expected_external_id, peer.external_id);
            try std.testing.expectEqualStrings(transport.expected_certificate_sha256, peer.certificate_sha256.?);
            try std.testing.expectEqual(@as(usize, 2), request.headers.len);
            var found_api = false;
            var found_accept = false;
            for (request.headers) |header| {
                if (std.mem.eql(u8, header.name, codec.header_api_key)) {
                    try std.testing.expectEqualStrings(transport.expected_api_key, header.value);
                    found_api = true;
                } else if (std.mem.eql(u8, header.name, codec.header_accept)) {
                    try std.testing.expectEqualStrings(codec.accept_json, header.value);
                    found_accept = true;
                } else {
                    return error.UnexpectedHeader;
                }
            }
            try std.testing.expect(found_api and found_accept);
        }
    }
};

test "pinned transport binds GET headers and peer and rejects caller overrides" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);

    var transport = try PinnedTransport.init(
        std.testing.allocator,
        harness.transport.asTransport(),
        fx.endpoint,
        fx.external_id,
        codec.default_port,
        TestSupport.pinArray(),
        fx.api_key,
    );
    defer transport.deinit();

    var response: h.TransportResponse = .{ .status = 0, .body = "" };
    try transport.send(.{ .key = codec.path_bootstrap }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCount());
    try TestSupport.expectPinnedRequests(&harness.transport);

    const caller_tls = h.TransportRequest.TlsPeer{
        .endpoint = fx.endpoint,
        .port = codec.default_port,
        .external_id = fx.tls_id,
        .certificate_sha256 = fx.certificate_sha256,
    };
    const caller_http = h.TransportRequest.HttpPeer{ .endpoint = fx.endpoint, .port = codec.default_port };
    const caller_headers = [_]h.TransportRequest.Header{.{ .name = codec.header_api_key, .value = "different" }};
    const invalid_requests = [_]h.TransportRequest{
        .{ .key = "POST /proxy/protect/api/bootstrap" },
        .{ .key = "GET /proxy/protect/api/cameras" },
        .{ .key = codec.path_events ++ "&offset=200" },
        .{ .key = codec.path_bootstrap, .body = "{}" },
        .{ .key = codec.path_bootstrap, .headers = &caller_headers },
        .{ .key = codec.path_bootstrap, .tls_peer = caller_tls },
        .{ .key = codec.path_bootstrap, .http_peer = caller_http },
    };
    for (invalid_requests) |request| {
        var denied_response: h.TransportResponse = .{ .status = 0, .body = "" };
        try std.testing.expectError(error.InvalidConfig, transport.send(request, &denied_response));
    }
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCount());

    transport.deinit();
    transport.deinit();
    try std.testing.expectEqual(@as(usize, 0), transport.api_key.len);
    try std.testing.expectError(error.Cancelled, transport.send(.{ .key = codec.path_bootstrap }, &response));
}

test "alternate HTTPS port is carried in the pinned peer" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    harness.transport.expected_port = codec.alternate_port;
    try harness.putSecret();
    var config = fx.localConfig(fx.settings);
    config.port = codec.alternate_port;
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    var client = try Client.open(&harness.context, config);
    defer client.close();

    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, &codec.supported_kinds);
    defer inventory.deinit();
    inventory.begin();
    var inventory_handle = inventory.asInventory();
    try client.enumerate(&inventory_handle);
    try std.testing.expectEqual(@as(usize, 2), harness.transport.requestCount());
    try TestSupport.expectPinnedRequests(&harness.transport);
}

test "open validates config and scoped secret before any request" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();

    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, fx.localConfig(fx.settings)));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 1), harness.secrets.get_calls);

    var bad = fx.localConfig(fx.settings);
    bad.integration_id = "hue";
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = fx.localConfig(fx.settings);
    bad.config_version = 2;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = fx.localConfig(fx.settings);
    bad.endpoint = "127.0.0.1";
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = fx.localConfig(fx.settings);
    bad.port = 80;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = fx.localConfig(fx.settings);
    bad.settings = fx.settings_extra;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = fx.localConfig(fx.settings);
    bad.external_id = "sha256:" ++ fx.other_pin;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = fx.localConfig(fx.settings);
    bad.secret = null;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = fx.localConfig(fx.settings);
    bad.secret = .{ .scope = "hue", .key = codec.credential_key };
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, bad));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 1), harness.secrets.get_calls);

    try harness.secrets.put(codec.integration_id, codec.credential_key, "bad key with space");
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, fx.localConfig(fx.settings)));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 2), harness.secrets.get_calls);

    harness.secrets.forced_error = error.Offline;
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, fx.localConfig(fx.settings)));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
    harness.secrets.forced_error = null;

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, Client.open(&harness.context, fx.localConfig(fx.settings)));
    try std.testing.expectEqual(@as(usize, 3), harness.secrets.get_calls);
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
}

test "enumerate stages cameras and all read-only capability endpoints" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCount());

    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, &codec.supported_kinds);
    defer inventory.deinit();
    inventory.begin();
    var handle = inventory.asInventory();
    try client.enumerate(&handle);
    try inventory.commit();

    try std.testing.expectEqual(@as(usize, 2), inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings("camera:" ++ fx.camera_1_id, inventory.committed_devices.items[0].external_id);
    try std.testing.expectEqualStrings("Front Door Synthetic", inventory.committed_devices.items[0].name);
    try std.testing.expectEqualStrings("camera:" ++ fx.camera_2_id, inventory.committed_devices.items[1].external_id);
    try std.testing.expectEqualStrings("Garage Synthetic", inventory.committed_devices.items[1].name);
    for ([_][]const u8{ "camera:" ++ fx.camera_1_id, "camera:" ++ fx.camera_2_id }) |device| {
        try std.testing.expect(inventory.hasCapability(device, codec.capability_endpoint, .device_status));
        try std.testing.expect(inventory.hasCapability(device, codec.capability_endpoint, .recording_state));
        try std.testing.expect(inventory.hasCapability(device, codec.capability_endpoint, .motion));
        try std.testing.expect(inventory.hasCapability(device, codec.doorbell_event_endpoint, .event));
        try std.testing.expect(inventory.hasCapability(device, codec.motion_event_endpoint, .event));
    }
    for (inventory.committed_caps.items) |capability| {
        try std.testing.expectEqual(h.Access.read, capability.descriptor.access);
        try h.ensureCanonical(capability.descriptor);
    }
    try std.testing.expectEqual(@as(usize, 2), harness.transport.requestCountFor(codec.path_bootstrap));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCountFor(codec.path_events));
    try TestSupport.expectPinnedRequests(&harness.transport);

    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_duplicate_key);
    inventory.begin();
    try std.testing.expectError(error.InvalidResponse, client.enumerate(&handle));
    try std.testing.expectEqual(@as(usize, 0), inventory.staged_devices.items.len);
    try std.testing.expectEqual(@as(usize, 0), inventory.staged_caps.items.len);
    try std.testing.expectEqual(@as(usize, 0), inventory.stage_calls);
}

test "refresh maps bootstrap status recording and initial motion" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();

    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    harness.advance(1234);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_statuses, 200, fx.events_empty);
    try client.refresh(&out);

    try std.testing.expectEqual(@as(usize, 21), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    const expected = [_]struct { id: []const u8, status: []const u8, recording: []const u8 }{
        .{ .id = "camera:cam-online-recording", .status = "online", .recording = "recording" },
        .{ .id = "camera:cam-online-idle", .status = "online", .recording = "idle" },
        .{ .id = "camera:cam-offline", .status = "offline", .recording = "unavailable" },
        .{ .id = "camera:cam-upgrading", .status = "upgrading", .recording = "recording" },
        .{ .id = "camera:cam-pending", .status = "pending", .recording = "unavailable" },
        .{ .id = "camera:cam-disabled", .status = "online", .recording = "disabled" },
        .{ .id = "camera:cam-unknown", .status = "unknown", .recording = "unknown" },
    };
    for (expected) |item| {
        const status = sink.findWithEndpoint(item.id, codec.capability_endpoint, .device_status) orelse return error.MissingStatus;
        try std.testing.expectEqualStrings(item.status, status.value.symbol);
        try std.testing.expectEqual(h.Quality.confirmed, status.quality);
        try std.testing.expectEqual(harness.clock.utc_ms, status.observed_utc_ms);
        const recording = sink.findWithEndpoint(item.id, codec.capability_endpoint, .recording_state) orelse return error.MissingRecording;
        try std.testing.expectEqualStrings(item.recording, recording.value.symbol);
        const motion = sink.findWithEndpoint(item.id, codec.capability_endpoint, .motion) orelse return error.MissingMotion;
        try std.testing.expect(!motion.value.boolean);
        const expected_quality: h.Quality = if (std.mem.eql(u8, item.status, "online")) .confirmed else .unavailable;
        try std.testing.expectEqual(expected_quality, motion.quality);
    }
    try TestSupport.expectPinnedRequests(&harness.transport);
}

test "baseline new motion doorbell and duplicate events are bounded and deduplicated" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    const device = "camera:" ++ fx.camera_1_id;

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_baseline);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    const active = TestSupport.latestObservation(&sink, device, .motion).?;
    try std.testing.expect(active.value.boolean);
    try std.testing.expectEqual(h.Quality.confirmed, active.quality);

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_baseline);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    try std.testing.expect(TestSupport.latestObservation(&sink, device, .motion).?.value.boolean);

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_start);
    try client.refresh(&out);
    try std.testing.expect((TestSupport.latestObservation(&sink, device, .motion) orelse return error.MissingMotion).value.boolean);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    const motion_event = sink.findEvent(device, codec.motion_event_endpoint, .event) orelse return error.MissingMotionEvent;
    try std.testing.expectEqualStrings("evt-motion-start-0001", motion_event.vendor_event_id);
    try std.testing.expect(motion_event.vendor_event_id.len <= codec.max_vendor_event_id_len);

    // Replaying the same event ID cannot produce another trigger or transition.
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_start);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    try std.testing.expect((TestSupport.latestObservation(&sink, device, .motion) orelse return error.MissingMotion).value.boolean);

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_end);
    try client.refresh(&out);
    try std.testing.expect(!(TestSupport.latestObservation(&sink, device, .motion) orelse return error.MissingMotion).value.boolean);
    try std.testing.expectEqual(@as(usize, 2), sink.events.items.len);

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_doorbell);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 3), sink.events.items.len);
    const doorbell = sink.findEvent(device, codec.doorbell_event_endpoint, .event) orelse return error.MissingDoorbell;
    try std.testing.expectEqualStrings("evt-ring-0001", doorbell.vendor_event_id);
    try std.testing.expect(!(TestSupport.latestObservation(&sink, device, .motion) orelse return error.MissingMotion).value.boolean);

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_duplicate_id);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 4), sink.events.items.len);

    const before = sink.observations.items.len;
    for ([_][]const u8{ fx.events_malformed_entries, fx.events_oversized_id }) |invalid| {
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, invalid);
        try std.testing.expectError(error.InvalidResponse, client.refresh(&out));
        try std.testing.expectEqual(before, sink.observations.items.len);
        try std.testing.expectEqual(@as(usize, 4), sink.events.items.len);
    }
    const mixed =
        \\[{"id":"other","type":"smartDetectZone","camera":"cam-synthetic-0001","start":1},
        \\ {"id":"evt-valid-doorbell","type":"doorbellRing","camera":{"id":"cam-synthetic-0001"}}]
    ;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, mixed);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 5), sink.events.items.len);
    try std.testing.expectEqualStrings("evt-valid-doorbell", sink.events.items[4].vendor_event_id);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200,
        \\[{"id":"gone","type":"motion","camera":"missing-camera","start":100}]
    );
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 5), sink.events.items.len);
    try std.testing.expect(harness.logger.contains("unresolved camera"));
    try TestSupport.expectPinnedRequests(&harness.transport);
}

test "malformed bootstrap and event envelopes emit no partial observations" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();

    const bad_bootstrap = [_][]const u8{
        fx.bootstrap_missing_nvr,
        fx.bootstrap_missing_identity,
        fx.bootstrap_missing_cameras,
        fx.bootstrap_duplicate_key,
        fx.bootstrap_duplicate_camera_key,
        fx.bootstrap_duplicate_camera_ids,
        fx.bootstrap_bad_recording_settings,
    };
    for (bad_bootstrap) |body| {
        harness.transport.clearReplies();
        try harness.transport.script(codec.path_bootstrap, 200, body);
        const before = sink.observations.items.len;
        try std.testing.expectError(error.InvalidResponse, client.refresh(&out));
        try std.testing.expectEqual(before, sink.observations.items.len);
        try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
        try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCountFor(codec.path_events));
    }

    const oversized = try std.testing.allocator.alloc(u8, codec.max_body_bytes + 1);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, ' ');
    harness.transport.clearReplies();
    try harness.transport.script(codec.path_bootstrap, 200, oversized);
    try std.testing.expectError(error.InvalidResponse, client.refresh(&out));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);

    const bad_events = [_][]const u8{
        fx.events_malformed_envelope, fx.events_duplicate_key, "{", "{\"data\":[]}",
        fx.events_malformed_entries,  fx.events_oversized_id,
        \\[{"id":"valid","type":"ring","camera":"cam-synthetic-0001"},{"id":"broken","type":"motion","camera":"cam-synthetic-0001","start":10,"end":2}]
        ,
        \\[{"id":"valid","type":"motion","camera":"cam-synthetic-0001","start":1},{"id":"broken","type":"doorbellRing"}]
        ,
    };
    for (bad_events) |events_body| {
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, events_body);
        const before = sink.observations.items.len;
        try std.testing.expectError(error.InvalidResponse, client.refresh(&out));
        try std.testing.expectEqual(before, sink.observations.items.len);
        try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    }

    // A malformed events response did not establish the baseline. The next
    // successful response still seeds historical IDs without emitting them.
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_baseline);
    try client.refresh(&out);
    try std.testing.expect(sink.observations.items.len > 0);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
}

test "transport and HTTP errors map correctly and recover without losing baseline" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();

    const cases = [_]struct { status: u16, expected: h.DriverError }{
        .{ .status = 408, .expected = error.Timeout },
        .{ .status = 500, .expected = error.Offline },
        .{ .status = 503, .expected = error.Offline },
        .{ .status = 404, .expected = error.InvalidResponse },
        .{ .status = 302, .expected = error.InvalidResponse },
    };
    for (cases) |case| {
        harness.transport.clearReplies();
        try harness.transport.script(codec.path_bootstrap, case.status, "");
        const before = sink.observations.items.len;
        try std.testing.expectError(case.expected, client.refresh(&out));
        try std.testing.expectEqual(before, sink.observations.items.len);
        try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);

        // A transient failure is recoverable on the next poll.
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
        try client.refresh(&out);
    }

    const transport_cases = [_]h.DriverError{ error.Timeout, error.Offline, error.Transport };
    for (transport_cases) |expected| {
        harness.transport.clearReplies();
        try harness.transport.scriptError(codec.path_bootstrap, expected);
        const before = sink.observations.items.len;
        try std.testing.expectError(expected, client.refresh(&out));
        try std.testing.expectEqual(before, sink.observations.items.len);
    }

    // Events failures happen after a valid bootstrap but before any emission.
    const event_cases = [_]struct { status: u16, expected: h.DriverError }{
        .{ .status = 408, .expected = error.Timeout },
        .{ .status = 500, .expected = error.Offline },
        .{ .status = 302, .expected = error.InvalidResponse },
    };
    for (event_cases) |case| {
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, case.status, "");
        const before = sink.observations.items.len;
        try std.testing.expectError(case.expected, client.refresh(&out));
        try std.testing.expectEqual(before, sink.observations.items.len);
        try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    }
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
}

test "401 and 403 are sticky and events auth failure emits nothing" {
    const fx = TestSupport.fx;
    for ([_]u16{ 401, 403 }) |status| {
        var harness: fx.Harness = .{};
        harness.init(std.testing.allocator);
        defer harness.deinit();
        var client = try TestSupport.open(&harness);
        defer client.close();
        var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
        defer sink.deinit();
        var out = sink.asSink();
        var inventory = fx.TransactionalInventory.init(std.testing.allocator, &codec.supported_kinds);
        defer inventory.deinit();
        inventory.begin();
        var inventory_handle = inventory.asInventory();

        harness.transport.clearReplies();
        try harness.transport.script(codec.path_bootstrap, status, "");
        try std.testing.expectError(error.Unauthorized, client.refresh(&out));
        try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
        const before = harness.transport.requestCount();
        try std.testing.expectError(error.Unauthorized, client.refresh(&out));
        try std.testing.expectError(error.Unauthorized, client.enumerate(&inventory_handle));
        try std.testing.expectEqual(before, harness.transport.requestCount());
        try std.testing.expect(!harness.logger.contains(fx.api_key));
    }

    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 403, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    const before = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    try std.testing.expectEqual(before, harness.transport.requestCount());
}

test "events 404 and 405 are unsupported without blocking later baseline recovery" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();

    for ([_]u16{ 404, 405 }, 0..) |status, index| {
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, status, "");
        try client.refresh(&out);
        try std.testing.expect(sink.observations.items.len > 0);
        try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
        try std.testing.expectEqual(index + 1, harness.transport.requestCountFor(codec.path_events));
        const motion = TestSupport.latestObservation(&sink, "camera:" ++ fx.camera_1_id, .motion).?;
        try std.testing.expectEqual(h.Quality.unavailable, motion.quality);
    }
    harness.transport.clearReplies();
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    try harness.transport.scriptError(codec.path_events, error.Unsupported);
    try client.refresh(&out);
    try std.testing.expectEqual(h.Quality.unavailable, TestSupport.latestObservation(&sink, "camera:" ++ fx.camera_1_id, .motion).?.quality);
    try std.testing.expect(!client.events_baselined);

    // A 404/405 is not a successful event-list response, so it cannot seed
    // the baseline. A later valid list still seeds IDs without emitting them.
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_baseline);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    const baseline = TestSupport.latestObservation(&sink, "camera:" ++ fx.camera_1_id, .motion).?;
    try std.testing.expect(baseline.value.boolean and baseline.quality == .confirmed);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 404, "");
    try client.refresh(&out);
    try std.testing.expectEqual(h.Quality.unavailable, TestSupport.latestObservation(&sink, "camera:" ++ fx.camera_1_id, .motion).?.quality);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_doorbell);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    try TestSupport.expectPinnedRequests(&harness.transport);
}

test "cancellation before and during either request emits no observations" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, client.refresh(&out));
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    harness.cancellation.reset();

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
    harness.transport.cancel_on_send = &harness.cancellation;
    try std.testing.expectError(error.Cancelled, client.refresh(&out));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCountFor(codec.path_events));
    harness.transport.cancel_on_send = null;
    harness.cancellation.reset();

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
    // Request history is cumulative across the cancellation phases. Arm on
    // the second send of this refresh so bootstrap succeeds before cancellation.
    harness.transport.cancel_on_send_after = harness.transport.requestCount() + 2;
    harness.transport.cancel_on_send = &harness.cancellation;
    try std.testing.expectError(error.Cancelled, client.refresh(&out));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCountFor(codec.path_events));
    harness.transport.cancel_on_send = null;
    harness.transport.cancel_on_send_after = null;
    harness.cancellation.reset();

    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
    try client.refresh(&out);
    try std.testing.expect(sink.observations.items.len > 0);
}

test "close is idempotent and blocks all later sends" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    client.close();
    client.close();
    try std.testing.expectEqual(@as(usize, 0), client.transport.api_key.len);

    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, &codec.supported_kinds);
    defer inventory.deinit();
    inventory.begin();
    var inventory_handle = inventory.asInventory();
    try std.testing.expectError(error.Cancelled, client.refresh(&out));
    try std.testing.expectError(error.Cancelled, client.enumerate(&inventory_handle));
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCount());
}

test "NVR identity is live-verified independently of the rotatable certificate and TLS failures recover" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.putSecret();
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_wrong_identity);
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, fx.localConfig(fx.settings)));
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_missing_identity);
    try std.testing.expectError(error.InvalidResponse, Client.open(&harness.context, fx.localConfig(fx.settings)));
    harness.transport.expected_certificate_sha256 = fx.other_pin;
    harness.transport.expected_external_id = "sha256:" ++ fx.other_pin;
    harness.transport.verified_peer_id = harness.transport.expected_external_id;
    const before = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, fx.localConfig(fx.settings)));
    try std.testing.expectEqual(before, harness.transport.requestCount());
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    var client = try Client.open(&harness.context, fx.localConfig(fx.rotated_settings));
    defer client.close();
    try std.testing.expectEqualStrings(fx.external_id, client.transport.external_id);
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    try harness.transport.scriptError(codec.path_bootstrap, error.Unauthorized);
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    harness.transport.verified_peer_id = null;
    try harness.transport.script(codec.path_bootstrap, 401, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    harness.transport.verified_peer_id = harness.transport.expected_external_id;
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_wrong_identity);
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    try std.testing.expect(!client.auth_failed and !harness.logger.contains("authentication"));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_baseline);
    try client.refresh(&out);
    try std.testing.expectEqualStrings("online", sink.find("camera:" ++ fx.camera_1_id, .device_status).?.value.symbol);
}

test "restart reconstructs active motion without edges and same-ID completion cannot replay or regress" {
    const fx = TestSupport.fx;
    const device = "camera:" ++ fx.camera_1_id;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    {
        var client = try TestSupport.open(&harness);
        defer client.close();
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
        try client.refresh(&out);
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_start);
        try client.refresh(&out);
        try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    }
    var restarted = try TestSupport.open(&harness);
    defer restarted.close();
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_start);
    try restarted.refresh(&out);
    const active = TestSupport.latestObservation(&sink, device, .motion).?;
    try std.testing.expect(active.value.boolean and active.quality == .confirmed);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    for ([_][]const u8{ fx.events_same_id_end, fx.events_same_id_end, fx.events_new_motion_start }) |events| {
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, events);
        try restarted.refresh(&out);
        const clear = TestSupport.latestObservation(&sink, device, .motion).?;
        try std.testing.expect(!clear.value.boolean and clear.quality == .confirmed);
        try std.testing.expectEqual(@as(usize, 2), sink.events.items.len);
        try std.testing.expectEqualStrings("evt-motion-start-0001", sink.events.items[1].vendor_event_id);
    }
    const before = sink.observations.items.len;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200,
        \\[{"id":"evt-motion-start-0001","type":"motion","camera":"cam-synthetic-0002","start":1700000000100}]
    );
    try std.testing.expectError(error.InvalidResponse, restarted.refresh(&out));
    try std.testing.expectEqual(before, sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 2), sink.events.items.len);
}

test "motion is chronological across newest-first pages with stable ties and offline quality" {
    const fx = TestSupport.fx;
    const device = "camera:" ++ fx.camera_1_id;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
    try client.refresh(&out);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_out_of_order);
    try client.refresh(&out);
    const expected = [_][]const u8{ "first", "second", "ring-a", "ring-b", "last" };
    try std.testing.expectEqual(expected.len, sink.events.items.len);
    for (expected, sink.events.items) |id, event| try std.testing.expectEqualStrings(id, event.vendor_event_id);
    try std.testing.expect(!TestSupport.latestObservation(&sink, device, .motion).?.value.boolean);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200,
        \\[{"id":"late","type":"motion","camera":"cam-synthetic-0001","start":250}]
    );
    try client.refresh(&out);
    try std.testing.expect(!TestSupport.latestObservation(&sink, device, .motion).?.value.boolean);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_start);
    try client.refresh(&out);
    try std.testing.expect(TestSupport.latestObservation(&sink, device, .motion).?.value.boolean);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_offline, 200, fx.events_new_motion_start);
    try client.refresh(&out);
    try std.testing.expectEqual(h.Quality.unavailable, TestSupport.latestObservation(&sink, device, .motion).?.quality);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
    try client.refresh(&out);
    try std.testing.expectEqual(h.Quality.unknown, TestSupport.latestObservation(&sink, device, .motion).?.quality);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_same_id_end);
    try client.refresh(&out);
    const clear = TestSupport.latestObservation(&sink, device, .motion).?;
    try std.testing.expect(clear.quality == .confirmed and !clear.value.boolean);
}

test "full newest-first pages preserve overlap through eviction and report unrecoverable bursts" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    const Page = struct { newest: usize, older: ?usize = null, total: usize };
    const pages = [_]Page{
        .{ .newest = 100, .total = 0 },
        .{ .newest = 199, .total = 99 },
        .{ .newest = 298, .total = 198 },
        .{ .newest = 418, .older = 318, .total = 318 },
        .{ .newest = 418, .total = 318 },
        .{ .newest = 700, .older = 600, .total = 518 },
        .{ .newest = 700, .total = 518 },
    };
    for (pages) |page| {
        const body = try fx.eventPage(std.testing.allocator, page.newest, codec.max_events);
        defer std.testing.allocator.free(body);
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, body);
        if (page.older) |newest| {
            const older = try fx.eventPage(std.testing.allocator, newest, codec.max_events);
            defer std.testing.allocator.free(older);
            try harness.transport.script(codec.path_older_events, 200, older);
        }
        try client.refresh(&out);
        try std.testing.expectEqual(page.total, sink.events.items.len);
        try std.testing.expectEqual(page.newest == 700, harness.logger.contains("lost overlap"));
        try std.testing.expectEqual(h.Quality.unknown, TestSupport.latestObservation(&sink, "camera:" ++ fx.camera_1_id, .motion).?.quality);
    }
    try std.testing.expectEqual(@as(usize, 2), harness.transport.requestCountFor(codec.path_older_events));
    try TestSupport.expectPinnedRequests(&harness.transport);
    for (sink.events.items, 0..) |event, index| {
        var buffer: [32]u8 = undefined;
        const number = if (index < 318) index + 101 else index - 318 + 501;
        try std.testing.expectEqualStrings(try std.fmt.bufPrint(&buffer, "ring-{d}", .{number}), event.vendor_event_id);
    }
}

test "refresh enforces the total budget through bootstrap and events" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    harness.transport.elapsed_per_request_ms = 3000;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_baseline);
    try std.testing.expectError(error.Timeout, client.refresh(&out));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCountFor(codec.path_events));
    harness.transport.elapsed_per_request_ms = 1500;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_baseline);
    try std.testing.expectError(error.Timeout, client.refresh(&out));
    try std.testing.expectEqual(@as(u32, 1500), harness.transport.lastRequest().?.timeout_ms);
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try std.testing.expect(!client.events_baselined);
}

test "sink failure and callback cancellation keep baseline motion and event versions retryable" {
    const fx = TestSupport.fx;
    const device = "camera:" ++ fx.camera_1_id;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    sink.cancel_on_observe = &harness.cancellation;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_baseline);
    try std.testing.expectError(error.Cancelled, client.refresh(&out));
    try std.testing.expect(!client.events_baselined);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    harness.cancellation.reset();
    sink.cancel_on_observe = null;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
    try client.refresh(&out);
    try std.testing.expect(!TestSupport.latestObservation(&sink, device, .motion).?.value.boolean);
    for ([_]h.DriverError{ error.Busy, error.Cancelled }) |failure| {
        var failed = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
        defer failed.deinit();
        if (failure == error.Busy) failed.reject_event_at = 0 else failed.cancel_on_event = &harness.cancellation;
        var failed_out = failed.asSink();
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_start);
        try std.testing.expectError(failure, client.refresh(&failed_out));
        harness.cancellation.reset();
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_empty);
        try client.refresh(&out);
        try std.testing.expect(!TestSupport.latestObservation(&sink, device, .motion).?.value.boolean);
    }
    var missing = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer missing.deinit();
    var missing_out = missing.asSink();
    missing_out.event_fn = null;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_start);
    try std.testing.expectError(error.Unsupported, client.refresh(&missing_out));
    try std.testing.expectEqual(@as(usize, 0), missing.observations.items.len);
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_new_motion_start);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    try std.testing.expect(TestSupport.latestObservation(&sink, device, .motion).?.value.boolean);
    sink.reject_event_at = 1;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_same_id_end);
    try std.testing.expectError(error.Busy, client.refresh(&out));
    sink.reject_event_at = null;
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, fx.events_same_id_end);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 2), sink.events.items.len);
    try std.testing.expect(!TestSupport.latestObservation(&sink, device, .motion).?.value.boolean);
}

test "same-ID motion completion at the eviction boundary is not emitted twice" {
    const fx = TestSupport.fx;
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try TestSupport.open(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200,
        \\[{"id":"long","type":"motion","camera":"cam-synthetic-0001","start":0}]
    );
    try client.refresh(&out);
    for ([_]usize{ 99, 198, 199 }) |newest| {
        const page = try fx.eventPage(std.testing.allocator, newest, @min(newest, codec.max_events));
        defer std.testing.allocator.free(page);
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, page);
        try client.refresh(&out);
    }
    const tail =
        \\[{"id":"new","type":"ring","camera":"cam-synthetic-0001","start":201},
        \\ {"id":"long","type":"motion","camera":"cam-synthetic-0001","start":0,"end":200}]
    ;
    for (0..2) |_| {
        try TestSupport.scriptRefresh(&harness.transport, fx.bootstrap_valid, 200, tail);
        try client.refresh(&out);
        try std.testing.expectEqual(@as(usize, 201), sink.events.items.len);
        try std.testing.expectEqualStrings("long", sink.events.items[199].vendor_event_id);
        try std.testing.expectEqualStrings("new", sink.events.items[200].vendor_event_id);
        const motion = TestSupport.latestObservation(&sink, "camera:" ++ fx.camera_1_id, .motion).?;
        try std.testing.expect(motion.quality == .confirmed and !motion.value.boolean);
    }
}
