const std = @import("std");
const h = @import("home");
const core = @import("core");
const ipc = @import("ipc");
const st = @import("storage");
const replication = @import("replication");
const release_registry = @import("registry");
const fixture_registry = @import("fixture_registry");
const empty_registry = @import("empty_registry");
const runtime = @import("runtime_fixture");
const ble_host = @import("ble_host");
const ble_fx = @import("ble_fixtures");
const runtime_release = runtime;
const rules = @import("rules");

fn tmpAbsolutePath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator) ![]u8 {
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    return allocator.dupe(u8, buf[0..n]);
}

fn parseReplies(body: []const u8, power: *bool, brightness: *i64) !void {
    var it = std.mem.splitScalar(u8, body, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.InvalidResponse;
        const name = line[0..eq];
        const value = line[eq + 1 ..];
        if (std.mem.eql(u8, name, "power")) {
            power.* = std.mem.eql(u8, value, "1");
        } else if (std.mem.eql(u8, name, "brightness")) {
            brightness.* = try std.fmt.parseInt(i64, value, 10);
        }
    }
}

test "runtime config parser accepts documented fields and rejects invalid shapes" {
    const alloc = std.testing.allocator;
    const source =
        \\[
        \\  {
        \\    "integration": "sample",
        \\    "external_id": "sample-1",
        \\    "endpoint": "sim://sample-1",
        \\    "port": 8080,
        \\    "secret_scope": "sample",
        \\    "secret_key": "token",
        \\    "settings": {"mode": "test"}
        \\  }
        \\]
    ;
    var parsed = try runtime.parseConfig(alloc, source);
    defer parsed.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), parsed.instances.len);
    const instance = parsed.instances[0];
    try std.testing.expectEqualStrings("sample", instance.integration);
    try std.testing.expectEqualStrings("sample-1", instance.external_id);
    try std.testing.expectEqualStrings("sim://sample-1", instance.endpoint);
    try std.testing.expectEqual(@as(?u16, 8080), instance.port);
    try std.testing.expectEqualStrings("sample", instance.secret_scope.?);
    try std.testing.expectEqualStrings("token", instance.secret_key.?);
    try std.testing.expect(std.mem.find(u8, instance.settings_json, "\"mode\"") != null);

    try std.testing.expectError(error.InvalidConfig, runtime.parseConfig(alloc, "{}"));
    try std.testing.expectError(error.InvalidConfig, runtime.parseConfig(alloc, "[{\"integration\":\"sample\"}]"));
    try std.testing.expectError(error.InvalidConfig, runtime.parseConfig(
        alloc,
        "[{\"integration\":\"sample\",\"external_id\":\"x\",\"endpoint\":\"e\",\"unknown\":1}]",
    ));
    try std.testing.expectError(error.InvalidConfig, runtime.parseConfig(
        alloc,
        "[{\"integration\":\"sample\",\"external_id\":\"x\",\"endpoint\":\"e\",\"secret_scope\":\"s\"}]",
    ));
    try std.testing.expectError(error.InvalidConfig, runtime.parseConfig(
        alloc,
        "[{\"integration\":\"sample\",\"external_id\":\"x\",\"endpoint\":\"e\"},{\"integration\":\"sample\",\"external_id\":\"x\",\"endpoint\":\"f\"}]",
    ));
}

test "simulator transport handles sample protocol and persists write count" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const state_path = try std.fs.path.join(alloc, &.{ root, "sim-state.json" });
    defer alloc.free(state_path);

    var sim = try runtime.Simulator.open(alloc, std.testing.io, state_path);
    defer sim.deinit(alloc);
    var transport = sim.transport();
    var resp: h.TransportResponse = undefined;

    try transport.send(.{ .key = "GET state" }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    var power = true;
    var brightness: i64 = -1;
    try parseReplies(resp.body, &power, &brightness);
    try std.testing.expectEqual(false, power);
    try std.testing.expectEqual(@as(i64, 50), brightness);

    try transport.send(.{ .key = "poll" }, &resp);
    try std.testing.expectEqual(@as(u16, 204), resp.status);
    try std.testing.expectEqual(@as(u64, 0), sim.writeCount());

    try transport.send(.{ .key = "SET power", .body = "true" }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqual(@as(u64, 1), sim.writeCount());
    try std.testing.expectError(error.Transport, transport.send(.{ .key = "UNKNOWN" }, &resp));
    try std.testing.expectEqual(@as(u64, 1), sim.writeCount());

    var reloaded = try runtime.Simulator.open(alloc, std.testing.io, state_path);
    defer reloaded.deinit(alloc);
    try std.testing.expectEqual(@as(u64, 1), reloaded.writeCount());
    var reload_transport = reloaded.transport();
    try reload_transport.send(.{ .key = "GET state" }, &resp);
    try parseReplies(resp.body, &power, &brightness);
    try std.testing.expect(power);
}

test "command and public identifiers encode deterministically" {
    var id: [16]u8 = undefined;
    try std.testing.expect(runtime.decodeCommandId("018fd7e6-40b5-75a0-972d-44c2f78ccd78", &id));
    try std.testing.expectEqual(@as(u8, 0x01), id[0]);
    try std.testing.expectEqual(@as(u8, 0x78), id[15]);
    try std.testing.expect(runtime.decodeCommandId("018fd7e640b575a0972d44c2f78ccd78", &id));
    var hashed_a: [16]u8 = undefined;
    var hashed_b: [16]u8 = undefined;
    try std.testing.expect(runtime.decodeCommandId("cmd-1", &hashed_a));
    try std.testing.expect(runtime.decodeCommandId("cmd-1", &hashed_b));
    try std.testing.expectEqualSlices(u8, &hashed_a, &hashed_b);
    var hashed_c: [16]u8 = undefined;
    try std.testing.expect(runtime.decodeCommandId("cmd-2", &hashed_c));
    try std.testing.expect(!std.mem.eql(u8, &hashed_a, &hashed_c));
    try std.testing.expect(!runtime.decodeCommandId("", &id));

    var buf: [32]u8 = undefined;
    var pid = h.PublicId.nil();
    for (&pid.bytes, 0..) |*byte, index| byte.* = @intCast(index);
    const text = runtime.encodePublicId(pid, &buf);
    try std.testing.expectEqual(@as(usize, 32), text.len);
    try std.testing.expectEqual(pid, runtime.decodePublicId(text).?);
    try std.testing.expect(runtime.decodePublicId("not-an-id") == null);
}

const AdapterHarness = struct {
    allocator: std.mem.Allocator = undefined,
    scratch_buf: [4096]u8 = undefined,
    scratch: h.Scratch = undefined,
    clock: h.Clock = .{ .mono_ms = 1000, .utc_ms = 1_000_000 },
    cancellation: h.Cancellation = .{},
    logger: h.Logger = .{},
    response_buf: [256]u8 = undefined,
    response_len: usize = 0,
    observed: usize = 0,
    observed_power: ?h.Value = null,
    context: h.Context = undefined,

    fn init(self: *AdapterHarness, allocator: std.mem.Allocator) void {
        self.allocator = allocator;
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.context = .{
            .allocator = allocator,
            .scratch = &self.scratch,
            .clock = &self.clock,
            .cancellation = &self.cancellation,
            .logger = self.logger,
            .transport = .{ .ptr = self, .send_fn = sendTransport },
            .secrets = .{ .ptr = self, .get_fn = getSecret },
            .ble = .{},
        };
    }

    fn sendTransport(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *AdapterHarness = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, request.key, "GET state")) return error.Unsupported;
        self.response_len = (std.fmt.bufPrint(&self.response_buf, "power=0\nbrightness=42\ntemperature=215\nbattery=88\n", .{}) catch return error.InvalidResponse).len;
        response.status = 200;
        response.body = self.response_buf[0..self.response_len];
    }

    fn getSecret(ptr: *anyopaque, reference: h.SecretRef) h.DriverError![]const u8 {
        const self: *AdapterHarness = @ptrCast(@alignCast(ptr));
        _ = self;
        if (!std.mem.eql(u8, reference.scope, "sample") or !std.mem.eql(u8, reference.key, "token")) return error.Unauthorized;
        return "test-secret";
    }

    fn observe(ptr: *anyopaque, key: h.Key, value: h.Value, quality: h.Quality, observed_utc_ms: u64) h.DriverError!void {
        _ = quality;
        _ = observed_utc_ms;
        const self: *AdapterHarness = @ptrCast(@alignCast(ptr));
        self.observed += 1;
        if (std.mem.eql(u8, key.external_device, "sample-1") and key.kind == .power) self.observed_power = value;
    }

    fn event(ptr: *anyopaque, key: h.Key, value: h.Value, id: []const u8) h.DriverError!void {
        _ = ptr;
        _ = key;
        _ = value;
        _ = id;
    }
};

test "generated adapter exposes fixture driver manifest, service index and typed hooks" {
    try std.testing.expectEqual(@as(usize, 1), fixture_registry.count);
    try std.testing.expectEqualStrings("sample", fixture_registry.drivers[0].id);
    try std.testing.expect(fixture_registry.drivers[0].has(.poll));
    try std.testing.expect(fixture_registry.drivers[0].has(.execute));
    try std.testing.expect(fixture_registry.drivers[0].has(.deinit));
    try std.testing.expect(fixture_registry.drivers[0].has(.identify));
    try std.testing.expect(fixture_registry.drivers[0].has(.discover));
    try std.testing.expectEqual(@as(?usize, 0), fixture_registry.driverIndex("sample"));
    try std.testing.expect(fixture_registry.driverIndex("missing") == null);
    try std.testing.expectEqual(@as(usize, 1), fixture_registry.service_index.mdns.len);
    try std.testing.expectEqualStrings("_sample._tcp.local.", fixture_registry.service_index.mdns[0].service);
    try std.testing.expectEqual(@as(usize, 0), fixture_registry.service_index.mdns[0].driver_index);

    const alloc = std.testing.allocator;
    var harness: AdapterHarness = .{};
    harness.init(alloc);
    var any = fixture_registry.AnyDriver{ .none = {} };
    defer fixture_registry.deinitDriver(&any);
    try fixture_registry.initDriver(0, &harness.context, .{
        .integration_id = "sample",
        .external_id = "sample-1",
        .endpoint = "sim://sample-1",
        .secret = .{ .scope = "sample", .key = "token" },
    }, &any);
    try std.testing.expect(std.meta.activeTag(any) != .none);

    var state = core.StateStore.init(alloc);
    defer state.deinit();
    const instance = try state.ensureInstance("sample", "sample-1", "Sample");
    var tx = try state.beginInventory(instance);
    defer tx.deinit();
    var inventory = tx.inventory();
    try fixture_registry.enumerate(&any, &inventory);
    try tx.commit();
    const device = state.deviceById(core.state.deviceId(instance, "sample-1")).?;
    try std.testing.expectEqualStrings("Sample Fixture Device", device.name);

    var sink = h.Sink{ .ptr = &harness, .observe_fn = AdapterHarness.observe, .event_fn = AdapterHarness.event };
    try fixture_registry.refresh(&any, &sink);
    try std.testing.expectEqual(@as(usize, 4), harness.observed);
    try std.testing.expectEqual(false, harness.observed_power.?.boolean);
    fixture_registry.deinitDriver(&any);
    try std.testing.expectEqual(h.DriverError.Unsupported, (fixture_registry.refresh(&any, &sink) catch |err| err));
}

test "release registry stays internally consistent and excludes fixture drivers" {
    try std.testing.expectEqual(release_registry.ids.len, release_registry.count);
    try std.testing.expectEqual(release_registry.drivers.len, release_registry.count);
    try std.testing.expectEqual(release_registry.manifests.len, release_registry.count);
    for (release_registry.ids, 0..) |id, index| {
        try std.testing.expectEqualStrings(id, release_registry.drivers[index].id);
        try std.testing.expectEqualStrings(id, release_registry.drivers[index].manifest.id);
        try std.testing.expectEqualStrings(id, release_registry.manifests[index].id);
        try std.testing.expectEqual(@as(?usize, index), release_registry.driverIndex(id));
    }
    // Fixture-only drivers never leak into the release adapter.
    try std.testing.expect(release_registry.driverIndex("sample") == null);
    try std.testing.expect(release_registry.driverIndex("hue") != null);
    for (release_registry.service_index.mdns) |entry| {
        try std.testing.expect(entry.driver_index < release_registry.count);
        try std.testing.expectEqualStrings(release_registry.ids[entry.driver_index], entry.driver_id);
    }
    for (release_registry.service_index.ssdp) |entry| {
        try std.testing.expect(entry.driver_index < release_registry.count);
        try std.testing.expectEqualStrings(release_registry.ids[entry.driver_index], entry.driver_id);
    }
    for (release_registry.service_index.vendor) |entry| {
        try std.testing.expect(entry.driver_index < release_registry.count);
        try std.testing.expectEqualStrings(release_registry.ids[entry.driver_index], entry.driver_id);
    }
    for (release_registry.service_index.ble) |entry| {
        try std.testing.expect(entry.driver_index < release_registry.count);
        try std.testing.expectEqualStrings(release_registry.ids[entry.driver_index], entry.driver_id);
    }
    // A driver with no matching service must not appear in the service index.
    var hue_has_mdns = false;
    for (release_registry.service_index.mdns) |entry| {
        if (std.mem.eql(u8, entry.driver_id, "hue") and
            std.mem.eql(u8, entry.service, "_hue._tcp.local."))
        {
            hue_has_mdns = true;
        }
    }
    try std.testing.expect(hue_has_mdns);

    // `none` is denied by every typed hook.
    var none = release_registry.AnyDriver{ .none = {} };
    defer release_registry.deinitDriver(&none);
    var sink = h.Sink{};
    var inventory = h.Inventory{};
    try std.testing.expectEqual(h.DriverError.Unsupported, (release_registry.enumerate(&none, &inventory) catch |err| err));
    try std.testing.expectEqual(h.DriverError.Unsupported, (release_registry.refresh(&none, &sink) catch |err| err));
    try std.testing.expectEqual(h.DriverError.Unsupported, (release_registry.poll(&none, &sink, 50) catch |err| err));
    try std.testing.expectEqual(h.DriverError.Unsupported, (release_registry.execute(&none, .{
        .command_id = @splat(0),
        .key = .{ .external_device = "x", .endpoint = "main", .kind = .power },
        .value = .{ .boolean = true },
        .deadline_mono_ms = 1,
    }) catch |err| err));
    var flow = h.Flow{
        .ptr = undefined,
        .integration_id = "missing",
        .candidate = .{ .advertisement = .{} },
        .token_fn = struct {
            fn token(_: *anyopaque) h.StepToken {
                return @splat(1);
            }
        }.token,
    };
    try std.testing.expectEqual(h.DriverError.InvalidConfig, (release_registry.setup(0, &flow, .start) catch |err| err));
}

test "empty registry adapter compiles and denies calls without integrations" {
    try std.testing.expectEqual(@as(usize, 0), empty_registry.count);
    try std.testing.expectEqual(@as(usize, 0), empty_registry.ids.len);
    try std.testing.expectEqual(@as(usize, 0), empty_registry.drivers.len);
    try std.testing.expectEqual(@as(usize, 0), empty_registry.manifests.len);
    try std.testing.expectEqual(@as(usize, 0), empty_registry.service_index.mdns.len);
    try std.testing.expectEqual(@as(usize, 0), empty_registry.service_index.ssdp.len);
    try std.testing.expectEqual(@as(usize, 0), empty_registry.service_index.vendor.len);
    try std.testing.expectEqual(@as(usize, 0), empty_registry.service_index.ble.len);
    try std.testing.expect(empty_registry.driverIndex("sample") == null);
    try std.testing.expectEqual(@as(?h.Hint, null), empty_registry.identify(0, .{}));
    try std.testing.expectEqual(h.DriverError.Unsupported, (empty_registry.discover(0, undefined) catch |err| err));
    var any = empty_registry.AnyDriver{ .none = {} };
    empty_registry.deinitDriver(&any);
    var sink = h.Sink{};
    var inventory = h.Inventory{};
    try std.testing.expectEqual(h.DriverError.Unsupported, (empty_registry.enumerate(&any, &inventory) catch |err| err));
    try std.testing.expectEqual(h.DriverError.Unsupported, (empty_registry.refresh(&any, &sink) catch |err| err));
    try std.testing.expectEqual(h.DriverError.Unsupported, (empty_registry.poll(&any, &sink, 50) catch |err| err));
    var flow = h.Flow{
        .ptr = undefined,
        .integration_id = "missing",
        .candidate = .{ .advertisement = .{} },
        .token_fn = struct {
            fn token(_: *anyopaque) h.StepToken {
                return @splat(1);
            }
        }.token,
    };
    try std.testing.expectEqual(h.DriverError.InvalidConfig, (empty_registry.setup(0, &flow, .start) catch |err| err));
}

test "simulator serves Hue CLIP resources, writes lights and reports added bulbs" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-state.json" });
    defer alloc.free(state_path);
    const initial_state =
        \\{
        \\  "version": 1,
        \\  "power": false,
        \\  "brightness": 50,
        \\  "temperature": 215,
        \\  "battery": 88,
        \\  "writes": 0,
        \\  "hue": {
        \\    "bridge_name": "Test Hue Bridge",
        \\    "lights": [
        \\      {"id":"light-1","device_id":"dev-hue-color-1","name":"Living room lamp","on":true,"brightness":72,"mirek":350,"xy":[0.4573,0.41]}
        \\    ],
        \\    "sensors": [
        \\      {"kind":"motion","id":"motion-1","device_id":"dev-hue-motion-1","name":"Hall sensor","motion":true},
        \\      {"kind":"light_level","id":"light-level-1","device_id":"dev-hue-motion-1","name":"Hall sensor","light_level":420},
        \\      {"kind":"temperature","id":"temperature-1","device_id":"dev-hue-motion-1","name":"Hall sensor","temperature":2150},
        \\      {"kind":"device_power","id":"power-1","device_id":"dev-hue-motion-1","name":"Hall sensor","battery":87.0},
        \\      {"kind":"button","id":"button-1","device_id":"dev-hue-button-1","name":"Hall button","button_event":"initial_press"}
        \\    ]
        \\  }
        \\}
    ;
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = state_path, .data = initial_state });

    var sim = try runtime.Simulator.open(alloc, std.testing.io, state_path);
    defer sim.deinit(alloc);
    var transport = sim.transport();
    var resp: h.TransportResponse = undefined;

    try transport.send(.{ .key = "GET /clip/v2/resource" }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"light-1\"") != null);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"motion-1\"") != null);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"power-1\"") != null);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"button-1\"") != null);

    try transport.send(.{ .key = "GET /eventstream/clip/v2" }, &resp);
    try std.testing.expectEqual(@as(u16, 204), resp.status);
    try std.testing.expectEqual(@as(u64, 0), sim.writeCount());

    try transport.send(.{
        .key = "PUT /clip/v2/resource/light/light-1",
        .body = "{\"on\":{\"on\":false}}",
    }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqual(@as(u64, 1), sim.writeCount());

    const persisted = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, state_path, std.testing.allocator, .limited(64 * 1024));
    defer alloc.free(persisted);
    try std.testing.expect(std.mem.find(u8, persisted, "\"writes\":1") != null);
    try std.testing.expect(std.mem.find(u8, persisted, "\"on\":false") != null);

    // Mutate the state file externally to add a second bulb; the event stream
    // reports the topology addition once, then returns 204 when idle.
    const updated =
        \\{
        \\  "version": 1,
        \\  "power": false,
        \\  "brightness": 50,
        \\  "temperature": 215,
        \\  "battery": 88,
        \\  "writes": 1,
        \\  "hue": {
        \\    "bridge_name": "Test Hue Bridge",
        \\    "lights": [
        \\      {"id":"light-1","device_id":"dev-hue-color-1","name":"Living room lamp","on":false,"brightness":72,"mirek":350,"xy":[0.4573,0.41]},
        \\      {"id":"light-2","device_id":"dev-hue-color-2","name":"Desk lamp","on":false,"brightness":10,"mirek":200,"xy":[0.3127,0.329]}
        \\    ],
        \\    "sensors": []
        \\  }
        \\}
    ;
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = state_path, .data = updated });
    try transport.send(.{ .key = "GET /eventstream/clip/v2" }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"type\":\"add\"") != null);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"light-2\"") != null);
    try transport.send(.{ .key = "GET /eventstream/clip/v2" }, &resp);
    try std.testing.expectEqual(@as(u16, 204), resp.status);

    try transport.send(.{
        .key = "PUT /clip/v2/resource/light/light-2",
        .body = "{\"dimming\":{\"brightness\":55}}",
    }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqual(@as(u64, 2), sim.writeCount());
    try transport.send(.{ .key = "GET /clip/v2/resource" }, &resp);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"brightness\":55") != null);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"light-2\"") != null);
}

test "setup flow limits pin five minute idle timeout and five failed submissions" {
    try std.testing.expectEqual(@as(u64, 5 * 60 * 1000), runtime.setup_idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 5), runtime.max_setup_failed_submissions);
    try std.testing.expect(!runtime.setupSessionExpired(1_000, 301_000));
    try std.testing.expect(runtime.setupSessionExpired(1_000, 301_001));
    try std.testing.expect(!runtime.setupSessionExpired(5_000, 4_000));
}
fn findRuntimeDevice(rt: *runtime_release.Runtime, external_id: []const u8) ?*core.state.Device {
    for (rt.engine.state.devices.items) |*device| {
        if (std.mem.eql(u8, device.external_id, external_id)) return device;
    }
    return null;
}

fn findRuntimeCapability(rt: *runtime_release.Runtime, device_id: h.PublicId, kind: h.Kind) ?*core.state.Capability {
    for (rt.engine.state.capabilities.items) |*capability| {
        if (capability.device_id.eql(device_id) and capability.kind == kind) return capability;
    }
    return null;
}

const battery_value_bytes = blk: {
    var table: [256][1]u8 = undefined;
    for (0..256) |index| table[index][0] = @intCast(index);
    break :blk table;
};

fn setBatteryValue(fake: *ble_fx.FakeBlueZ, char_path: []const u8, level: u8) !void {
    const updated = try fake.putProperty(char_path, "org.bluez.GattCharacteristic1", "Value", .{ .byte_array = &battery_value_bytes[level] });
    if (!updated) return error.TestUnexpectedResult;
}

test "runtime hosts configured battery driver, GATT notifications and BlueZ restart recovery" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, allocator);
    defer allocator.free(root);
    const db_path = try std.fs.path.join(allocator, &.{ root, "homed.db" });
    defer allocator.free(db_path);
    const config_path = try std.fs.path.join(allocator, &.{ root, "config.json" });
    defer allocator.free(config_path);
    const secrets_path = try std.fs.path.join(allocator, &.{ root, "homed.secrets" });
    defer allocator.free(secrets_path);

    const config_json =
        \\[
        \\  {
        \\    "integration": "battery",
        \\    "external_id": "bonded-battery-001",
        \\    "endpoint": "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01",
        \\    "secret_scope": "battery",
        \\    "secret_key": "enrollment",
        \\    "settings": {"profile": "bas"}
        \\  }
        \\]
    ;
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = config_path, .data = config_json });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = secrets_path, .data = "{\"battery:enrollment\":\"fixture-battery-secret\"}" });

    var fake = ble_fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(ble_fx.Fixtures.adapter_path, true, false);
    try fake.addBatteryPeripheral(
        ble_fx.Fixtures.device_path_a,
        ble_fx.Fixtures.address_a,
        ble_fx.Fixtures.service_path_a,
        ble_fx.Fixtures.characteristic_path_a,
        false,
        false,
        false,
    );
    try setBatteryValue(&fake, ble_fx.Fixtures.characteristic_path_a, 87);

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    const rt = try runtime_release.Runtime.init(allocator, std.testing.io, &env, .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .ble_bus = fake.asBus(),
        .ble_adapters = &.{"hci0"},
    });
    defer rt.deinit();

    try std.testing.expect(rt.ble_host != null);
    const host = rt.ble_host.?;
    const view = host.enrollmentView(ble_fx.Fixtures.device_path_a) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble_host.EndpointState.connected, view.state);
    try std.testing.expect(view.verified);
    try std.testing.expect(!view.writes_enabled);
    try std.testing.expectEqual(@as(u64, 0), host.statsSnapshot().pair_attempts);
    try std.testing.expectEqual(@as(u64, 0), host.statsSnapshot().gatt_writes);
    try std.testing.expect(host.statsSnapshot().gatt_subscribes >= 1);

    const device = findRuntimeDevice(rt, "bonded-battery-001") orelse return error.TestUnexpectedResult;
    const capability = findRuntimeCapability(rt, device.id, .battery) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(h.Access.read, capability.descriptor.access);
    try std.testing.expect(capability.state.reported != null);
    try std.testing.expectEqual(@as(i64, 87), capability.state.reported.?.integer);
    try std.testing.expectEqual(h.Quality.confirmed, capability.state.quality);
    const capability_id = capability.id;
    const device_id = device.id;

    // Duplicate notification frames in one tick are deduplicated by the driver.
    const revision_before = capability.state.revision;
    try fake.emitGattNotification(ble_fx.Fixtures.characteristic_path_a, &battery_value_bytes[90]);
    try fake.emitGattNotification(ble_fx.Fixtures.characteristic_path_a, &battery_value_bytes[90]);
    try rt.stepOnce();
    const updated_capability = findRuntimeCapability(rt, device_id, .battery) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i64, 90), updated_capability.state.reported.?.integer);
    try std.testing.expectEqual(h.Quality.confirmed, updated_capability.state.quality);
    try std.testing.expectEqual(revision_before + 1, updated_capability.state.revision);

    // Malformed GATT payload is rejected without producing a new observation.
    const revision_after_valid = updated_capability.state.revision;
    try fake.emitGattNotification(ble_fx.Fixtures.characteristic_path_a, &battery_value_bytes[101]);
    try rt.stepOnce();
    const after_invalid = findRuntimeCapability(rt, device_id, .battery) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i64, 90), after_invalid.state.reported.?.integer);
    try std.testing.expectEqual(revision_after_valid, after_invalid.state.revision);

    // Malformed manufacturer advertisements are ignored by the driver.
    const invalid_mfr = [_]ble_fx.ManufacturerFixture{
        .{ .company_id = 0x1234, .data = &[_]u8{ 0x42, 0x54 } },
    };
    try fake.emitDeviceProperties(ble_fx.Fixtures.device_path_a, &.{
        .{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &invalid_mfr } },
    }, &.{});
    try rt.stepOnce();
    const after_mfr = findRuntimeCapability(rt, device_id, .battery) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i64, 90), after_mfr.state.reported.?.integer);
    try std.testing.expectEqual(h.Quality.confirmed, after_mfr.state.quality);

    // BlueZ restart: stale, reconnect, re-resolve object paths, resubscribe and
    // deliver fresh data without duplicating devices or capabilities.
    try fake.beginRestart();
    try rt.stepOnce();
    try std.testing.expect(!host.isBluezAvailable());
    const stale_view = host.enrollmentView(ble_fx.Fixtures.device_path_a) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble_host.EndpointState.backoff, stale_view.state);
    const stale_capability = findRuntimeCapability(rt, device_id, .battery) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(h.Quality.stale, stale_capability.state.quality);

    fake.clearObjects();
    try fake.addAdapter(ble_fx.Fixtures.adapter_path, true, false);
    try fake.addBatteryPeripheral(
        ble_fx.Fixtures.device_path_a,
        ble_fx.Fixtures.address_a,
        ble_fx.Fixtures.service_path_a_new,
        ble_fx.Fixtures.characteristic_path_a_new,
        false,
        false,
        false,
    );
    try setBatteryValue(&fake, ble_fx.Fixtures.characteristic_path_a_new, 90);
    try fake.endRestart();
    try rt.stepOnce();
    try rt.stepOnce();
    try rt.stepOnce();
    const recovered_view = host.enrollmentView(ble_fx.Fixtures.device_path_a) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble_host.EndpointState.connected, recovered_view.state);
    try std.testing.expect(host.statsSnapshot().gatt_subscribes >= 2);
    try std.testing.expect(host.statsSnapshot().bluez_restarts >= 1);
    try std.testing.expectEqual(@as(usize, 1), host.trackedDeviceCount());
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
    const recovered_capability = findRuntimeCapability(rt, device_id, .battery) orelse return error.TestUnexpectedResult;
    try std.testing.expect(recovered_capability.id.eql(capability_id));
    try std.testing.expectEqual(@as(i64, 90), recovered_capability.state.reported.?.integer);
    try std.testing.expectEqual(h.Quality.confirmed, recovered_capability.state.quality);
    try std.testing.expectEqual(@as(usize, 1), rt.engine.state.devices.items.len);
    try std.testing.expectEqual(@as(usize, 0), host.statsSnapshot().gatt_writes);
}

test "runtime discovers a single BLE candidate without connecting or pairing" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, allocator);
    defer allocator.free(root);
    const db_path = try std.fs.path.join(allocator, &.{ root, "homed.db" });
    defer allocator.free(db_path);
    const config_path = try std.fs.path.join(allocator, &.{ root, "config.json" });
    defer allocator.free(config_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = config_path, .data = "[]" });

    var fake = ble_fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(ble_fx.Fixtures.adapter_path, true, false);
    try fake.addBatteryPeripheral(
        ble_fx.Fixtures.device_path_a,
        ble_fx.Fixtures.address_a,
        ble_fx.Fixtures.service_path_a,
        ble_fx.Fixtures.characteristic_path_a,
        false,
        false,
        false,
    );
    const mfr = [_]ble_fx.ManufacturerFixture{
        .{ .company_id = 0x1234, .data = &[_]u8{ 0x42, 0x54, 0x01, 78 } },
    };
    try fake.emitDeviceProperties(ble_fx.Fixtures.device_path_a, &.{
        .{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &mfr } },
    }, &.{});
    // Unrelated peripheral with only a manufacturer record must not match battery.
    try fake.putObject("/org/bluez/hci0/dev_C0_00_00_00_00_02", "org.bluez.Device1", blk: {
        const fixture = ble_fx.makeDeviceFixture(
            ble_fx.Fixtures.address_b,
            "public",
            false,
            false,
            false,
            &[_][]const u8{},
            &mfr,
            &[_]ble_fx.ServiceDataFixture{},
            -70,
            "Other",
        );
        break :blk fixture.slice();
    });

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    const rt = try runtime_release.Runtime.init(allocator, std.testing.io, &env, .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .ble_bus = fake.asBus(),
        .ble_adapters = &.{"hci0"},
    });
    defer rt.deinit();
    try std.testing.expectEqual(@as(usize, 1), rt.ble_candidates.items.len);
    const candidate = rt.ble_candidates.items[0];
    try std.testing.expectEqualStrings(ble_fx.Fixtures.device_path_a, candidate.device_key);
    try std.testing.expect(!std.mem.eql(u8, ble_fx.Fixtures.address_a, candidate.identity));
    try std.testing.expect(candidate.matches.items.len >= 1);
    try std.testing.expectEqual(@as(usize, 0), rt.engine.state.devices.items.len);
    const host = rt.ble_host.?;
    try std.testing.expectEqual(@as(u64, 0), host.statsSnapshot().pair_attempts);
    try std.testing.expectEqual(@as(u64, 0), host.statsSnapshot().connect_attempts);
    try std.testing.expectEqual(@as(u64, 0), host.statsSnapshot().gatt_writes);
    try std.testing.expect(host.isScanActive());
    try rt.startServer();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const path = try std.fs.path.join(alloc, &.{ root, "local.sock" });
    const ignore = try std.json.Stringify.valueAlloc(alloc, .{
        .v = 1,
        .kind = "discovery",
        .request_id = "hide-ble",
        .body = .{ .action = "set_ignore", .candidate_id = candidate.candidate_id, .ignored = true },
    }, .{});
    try std.testing.expect((try ipc.exchangeForTest(alloc, rt.server.?, path, ignore)).body.discovery.ignore_result.ignored);
    const ignored = try ipc.exchangeForTest(alloc, rt.server.?, path,
        \\{"v":1,"kind":"discovery","request_id":"hidden","body":{"action":"ignored"}}
    );
    try std.testing.expectEqualStrings(candidate.candidate_id, ignored.body.discovery.ignored_result.candidates[0].id);
    try std.testing.expectEqual(@as(u64, 0), host.statsSnapshot().connect_attempts);
}
test "runtime never merges a rotated BLE address or implicitly enrolls it" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, allocator);
    defer allocator.free(root);
    const db_path = try std.fs.path.join(allocator, &.{ root, "homed.db" });
    defer allocator.free(db_path);
    const config_path = try std.fs.path.join(allocator, &.{ root, "config.json" });
    defer allocator.free(config_path);
    const secrets_path = try std.fs.path.join(allocator, &.{ root, "homed.secrets" });
    defer allocator.free(secrets_path);
    const config_json =
        \\[
        \\  {
        \\    "integration": "battery",
        \\    "external_id": "bonded-battery-001",
        \\    "endpoint": "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01",
        \\    "secret_scope": "battery",
        \\    "secret_key": "enrollment",
        \\    "settings": {"profile": "bas"}
        \\  }
        \\]
    ;
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = config_path, .data = config_json });
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = secrets_path, .data = "{\"battery:enrollment\":\"fixture-battery-secret\"}" });

    var fake = ble_fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(ble_fx.Fixtures.adapter_path, true, false);
    try fake.addBatteryPeripheral(
        ble_fx.Fixtures.device_path_a,
        ble_fx.Fixtures.address_a,
        ble_fx.Fixtures.service_path_a,
        ble_fx.Fixtures.characteristic_path_a,
        false,
        false,
        false,
    );
    try setBatteryValue(&fake, ble_fx.Fixtures.characteristic_path_a, 87);

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    const rt = try runtime_release.Runtime.init(allocator, std.testing.io, &env, .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .ble_bus = fake.asBus(),
        .ble_adapters = &.{"hci0"},
    });
    defer rt.deinit();
    const host = rt.ble_host.?;
    const connects_before = host.statsSnapshot().connect_attempts;
    const device_count_before = rt.engine.state.devices.items.len;

    try fake.emitInterfacesRemoved(ble_fx.Fixtures.device_path_a, &.{"org.bluez.Device1"});
    fake.removePath(ble_fx.Fixtures.device_path_a);
    fake.removePath(ble_fx.Fixtures.service_path_a);
    fake.removePath(ble_fx.Fixtures.characteristic_path_a);
    try rt.stepOnce();

    try fake.addBatteryPeripheral(
        ble_fx.Fixtures.device_path_b,
        ble_fx.Fixtures.address_b,
        ble_fx.Fixtures.service_path_b,
        ble_fx.Fixtures.characteristic_path_b,
        false,
        false,
        false,
    );
    try setBatteryValue(&fake, ble_fx.Fixtures.characteristic_path_b, 91);
    const rotated_fixture = ble_fx.makeDeviceFixture(
        ble_fx.Fixtures.address_b,
        "random",
        false,
        false,
        false,
        &ble_fx.Fixtures.battery_uuid_list,
        &[_]ble_fx.ManufacturerFixture{},
        &[_]ble_fx.ServiceDataFixture{},
        -55,
        "Rotated Sensor",
    );
    try fake.emitInterfacesAdded(ble_fx.Fixtures.device_path_b, "org.bluez.Device1", rotated_fixture.slice());
    try rt.stepOnce();
    try rt.stepOnce();

    const view = host.enrollmentView(ble_fx.Fixtures.device_path_a) orelse return error.TestUnexpectedResult;
    try std.testing.expect(view.rotation_pending);
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
    try std.testing.expectEqual(@as(usize, 1), host.trackedDeviceCount());
    try std.testing.expectEqual(device_count_before, rt.engine.state.devices.items.len);
    try std.testing.expectEqual(connects_before, host.statsSnapshot().connect_attempts);
    try std.testing.expectEqual(@as(u64, 0), host.statsSnapshot().pair_attempts);
    try std.testing.expectEqual(@as(u64, 0), host.statsSnapshot().gatt_writes);

    var rotated_candidate_found = false;
    for (rt.ble_candidates.items) |candidate| {
        if (!std.mem.eql(u8, candidate.device_key, ble_fx.Fixtures.device_path_b)) continue;
        rotated_candidate_found = true;
        try std.testing.expect(!std.mem.eql(u8, candidate.identity, "bonded-battery-001"));
        try std.testing.expect(!std.mem.eql(u8, candidate.identity, ble_fx.Fixtures.address_b));
    }
    try std.testing.expect(rotated_candidate_found);
    var existing_instance_present = false;
    for (rt.engine.state.instances.items) |instance| {
        if (std.mem.eql(u8, instance.external_id, "bonded-battery-001")) existing_instance_present = true;
    }
    try std.testing.expect(existing_instance_present);
}

// ---------------------------------------------------------------------------
// Stage 3 integration: rules, timers, overrides, explain, history, simulation.

const stage3_bridge_id = "001788fffe123456";
const stage3_utc_base: u64 = 1_700_000_000_000;

fn writeTestText(path: []const u8, text: []const u8) !void {
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = path, .data = text });
}

fn readTestText(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, alloc, .limited(256 * 1024));
}

fn writeStage3Config(path: []const u8) !void {
    const config_json =
        \\[
        \\  {
        \\    "integration": "hue",
        \\    "external_id": "001788fffe123456",
        \\    "endpoint": "192.0.2.10",
        \\    "port": 443,
        \\    "secret_scope": "hue",
        \\    "secret_key": "clip_v2",
        \\    "settings": {"bridgeid":"001788fffe123456"}
        \\  }
        \\]
    ;
    try writeTestText(path, config_json);
}

fn writeStage3SimState(alloc: std.mem.Allocator, path: []const u8, lamp_on: bool, motion: bool, motion_valid: bool, lux: i64) !void {
    const text = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"writes":0,"hue":{{"bridge_name":"Stage3 Bridge","lights":[{{"id":"lamp-1","device_id":"dev-lamp-1","name":"Hall lamp","on":{},"brightness":50,"mirek":350,"xy":[0.4573,0.41]}}],"sensors":[{{"kind":"motion","id":"motion-1","device_id":"dev-motion-1","name":"Hall motion","motion":{},"motion_valid":{}}},{{"kind":"light_level","id":"lux-1","device_id":"dev-motion-1","name":"Hall lux","light_level":{}}}]}}}}
    , .{ lamp_on, motion, motion_valid, lux });
    defer alloc.free(text);
    try writeTestText(path, text);
}

fn writeSimClock(path: []const u8, mono_ms: u64, utc_ms: u64) !void {
    var buf: [128]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "{{\"mono_ms\":{d},\"utc_ms\":{d}}}", .{ mono_ms, utc_ms });
    try writeTestText(path, text);
}

fn writeStage3Rules(path: []const u8) !void {
    const rules_json =
        \\{
        \\  "rules": [
        \\    {
        \\      "v": 1,
        \\      "id": "hallway",
        \\      "when": {"cap": "motion-1", "becomes": true},
        \\      "if": [{"cap": "lux-1", "lt": 40}],
        \\      "then": [{"cap": "lamp-1", "set": true}],
        \\      "release": {
        \\        "when": {"cap": "motion-1", "equals": false, "for_s": 120},
        \\        "then": [{"cap": "lamp-1", "set": false}]
        \\      }
        \\    }
        \\  ]
        \\}
    ;
    try writeTestText(path, rules_json);
}

fn dbCount(rt: *runtime_release.Runtime, sql: [:0]const u8) !i64 {
    var tx = try rt.storage.?.beginRead();
    defer tx.deinit();
    return tx.queryScalarInt(sql);
}

fn dbTextAlloc(rt: *runtime_release.Runtime, alloc: std.mem.Allocator, sql: [:0]const u8) !?[]u8 {
    var tx = try rt.storage.?.beginRead();
    defer tx.deinit();
    const db = try tx.database();
    var stmt = try db.prepare(sql);
    defer stmt.finalize();
    if (!try stmt.step()) return null;
    const text = stmt.columnText(0) orelse return error.TestUnexpectedResult;
    return try alloc.dupe(u8, text);
}

fn findRuntimeCapabilityByEndpoint(rt: *runtime_release.Runtime, endpoint: []const u8, kind: h.Kind) ?*core.state.Capability {
    for (rt.engine.state.capabilities.items) |*capability| {
        if (std.mem.eql(u8, capability.endpoint, endpoint) and capability.kind == kind) return capability;
    }
    return null;
}

fn simLampOn(alloc: std.mem.Allocator, state_path: []const u8) !bool {
    const text = try readTestText(alloc, state_path);
    defer alloc.free(text);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, text, .{});
    defer parsed.deinit();
    const hue = parsed.value.object.get("hue") orelse return error.TestUnexpectedResult;
    const lights = hue.object.get("lights") orelse return error.TestUnexpectedResult;
    const light = lights.array.items[0];
    const on = light.object.get("on") orelse return error.TestUnexpectedResult;
    return on.bool;
}

test "runtime wires hallway rule through pipeline, timers, overrides, restart skip and explain" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "homed.secrets" });
    defer alloc.free(secrets_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-state.json" });
    defer alloc.free(state_path);
    const rules_path = try std.fs.path.join(alloc, &.{ root, "rules.json" });
    defer alloc.free(rules_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);

    try writeStage3Config(config_path);
    try writeTestText(secrets_path, "{\"hue:clip_v2\":\"stage3-fixture-credential\"}");
    try writeStage3SimState(alloc, state_path, false, false, true, 10);
    try writeStage3Rules(rules_path);
    try writeSimClock(clock_path, 1_000, stage3_utc_base);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .rules_path = rules_path,
        .refresh_interval_ms = 1_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    var rt_alive = true;
    defer if (rt_alive) rt.deinit();

    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM rules WHERE id = 'hallway' AND tombstoned = 0;"));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM timers;"));

    // Motion true + lux below threshold: lamp turns on through the shared
    // pipeline with a stored decision, cause chain and confirmed command.
    try writeStage3SimState(alloc, state_path, false, true, true, 10);
    try writeSimClock(clock_path, 6_000, stage3_utc_base + 5_000);
    try rt.stepOnce();
    try std.testing.expect(try simLampOn(alloc, state_path));
    const edge = rt.rule_engine.lastDecision().?;
    try std.testing.expectEqual(@as(rules.DecisionOutcome, .fired), edge.outcome);
    try std.testing.expectEqualStrings("hallway", edge.ruleIdText());
    try std.testing.expectEqual(@as(?core.CommandStatus, .confirmed), edge.action_results[0].command_status);

    const edge_payload = (try dbTextAlloc(rt, alloc, "SELECT payload_redacted_json FROM events WHERE kind = 'rule_decision' ORDER BY id DESC LIMIT 1;")) orelse return error.TestUnexpectedResult;
    defer alloc.free(edge_payload);
    try std.testing.expect(std.mem.find(u8, edge_payload, "\"rule\":\"hallway\"") != null);
    try std.testing.expect(std.mem.find(u8, edge_payload, "\"cap\":\"lamp-1\"") != null);
    try std.testing.expect(std.mem.find(u8, edge_payload, "\"command_status\":\"confirmed\"") != null);
    const command_status = (try dbTextAlloc(rt, alloc, "SELECT status FROM commands ORDER BY created_utc_ms DESC LIMIT 1;")) orelse return error.TestUnexpectedResult;
    defer alloc.free(command_status);
    try std.testing.expectEqualStrings("confirmed", command_status);

    rt.storage.?.flush();
    const wal_before_explain = rt.storage.?.stats().wal_size_bytes;
    const explained = try runtime_release.explainDatabase(alloc, db_path, .{ .rule_id = "hallway" });
    defer alloc.free(explained);
    try std.testing.expect(std.mem.find(u8, explained, "rule=hallway") != null);
    try std.testing.expect(std.mem.find(u8, explained, "action[0]") != null);
    try std.testing.expect(std.mem.find(u8, explained, "cap=lamp-1") != null);
    try std.testing.expect(std.mem.find(u8, explained, "command_status=confirmed") != null);
    try std.testing.expect(std.mem.find(u8, explained, "correlation=") != null);
    try std.testing.expect(std.mem.find(u8, explained, "cause_chain=") != null);
    const ai_explained = try runtime.runtime_ai.explainCli(alloc, std.testing.io, .{
        .db_path = db_path,
        .sim_fake = true,
    }, .{ .rule_id = "hallway" });
    defer alloc.free(ai_explained);
    const evidence = try std.json.parseFromSlice(std.json.Value, alloc, ai_explained, .{});
    defer evidence.deinit();
    const claim = evidence.value.object.get("claims").?.array.items[0].object;
    try std.testing.expectEqual(edge.cause_id, @as(u64, @intCast(claim.get("cause_id").?.integer)));
    try std.testing.expectEqual(wal_before_explain, rt.storage.?.stats().wal_size_bytes);

    // Motion false arms the persisted release timer in UTC with skip_missed.
    try writeStage3SimState(alloc, state_path, true, false, true, 10);
    try writeSimClock(clock_path, 11_000, stage3_utc_base + 10_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway' AND due_utc_ms = 1700000130000 AND restart_behavior = 'skip_missed' AND definition_json LIKE '%release%';"));

    // Fresh motion with raised illuminance cancels the release without firing.
    try writeStage3SimState(alloc, state_path, true, true, true, 90);
    try writeSimClock(clock_path, 16_000, stage3_utc_base + 15_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(rules.DecisionOutcome, .condition_false), rt.rule_engine.lastDecision().?.outcome);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));
    try std.testing.expect(try simLampOn(alloc, state_path));

    // Override CRUD persists and clear removes the row.
    const lamp_id = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?.id;
    try rt.setOverride(.{
        .id = "manual-override",
        .capability_id = lamp_id,
        .owner = "local-owner",
        .version = 1,
        .definition_json = "{\"manual\":true}",
    }, rt.engine.clock);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM overrides WHERE id = 'manual-override';"));
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM overrides WHERE capability_id = (SELECT id FROM capabilities WHERE endpoint = 'lamp-1' AND kind = 'power');"));
    try std.testing.expect(try rt.clearOverride(lamp_id));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM overrides;"));

    // Re-own and arm release, then confirm fresh absence fires it at the UTC
    // deadline and applies the physical off action.
    try writeStage3SimState(alloc, state_path, true, false, true, 10);
    try writeSimClock(clock_path, 17_000, stage3_utc_base + 16_000);
    try rt.stepOnce();
    try writeStage3SimState(alloc, state_path, true, true, true, 10);
    try writeSimClock(clock_path, 21_000, stage3_utc_base + 20_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(rules.DecisionOutcome, .fired), rt.rule_engine.lastDecision().?.outcome);
    try writeStage3SimState(alloc, state_path, true, false, true, 10);
    try writeSimClock(clock_path, 26_000, stage3_utc_base + 25_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));
    try writeSimClock(clock_path, 146_000, stage3_utc_base + 145_000);
    try rt.stepOnce();
    const release = rt.rule_engine.lastDecision().?;
    try std.testing.expectEqual(@as(rules.DecisionKind, .release), release.kind);
    try std.testing.expectEqual(@as(rules.DecisionOutcome, .fired), release.outcome);
    try std.testing.expectEqual(@as(?core.CommandStatus, .confirmed), release.action_results[0].command_status);
    try std.testing.expect(!try simLampOn(alloc, state_path));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));

    // Power loss mid-release: re-own/lamp on, arm release, stop before the
    // deadline, advance past it and restart. The missed physical action must
    // be skipped, the timer cleared and state restored.
    try writeStage3SimState(alloc, state_path, false, true, true, 10);
    try writeSimClock(clock_path, 147_000, stage3_utc_base + 146_000);
    try rt.stepOnce();
    try std.testing.expect(try simLampOn(alloc, state_path));
    try writeStage3SimState(alloc, state_path, true, false, true, 10);
    try writeSimClock(clock_path, 148_000, stage3_utc_base + 147_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));
    rt.deinit();
    rt_alive = false;
    try writeSimClock(clock_path, 300_000, stage3_utc_base + 300_000);
    const restarted = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer restarted.deinit();
    try std.testing.expect(try simLampOn(alloc, state_path));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(restarted, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));
    const skip_payload = (try dbTextAlloc(restarted, alloc, "SELECT payload_redacted_json FROM events WHERE kind = 'rule_decision' ORDER BY id DESC LIMIT 1;")) orelse return error.TestUnexpectedResult;
    defer alloc.free(skip_payload);
    try std.testing.expect(std.mem.find(u8, skip_payload, "\"outcome\":\"skipped_missed\"") != null);
    const after_skip = try runtime_release.explainDatabase(alloc, db_path, .{ .rule_id = "hallway" });
    defer alloc.free(after_skip);
    try std.testing.expect(std.mem.find(u8, after_skip, "outcome=skipped_missed") != null);
}

test "runtime manual command, stale occupancy and override suppress rule release actions" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "homed.secrets" });
    defer alloc.free(secrets_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-state.json" });
    defer alloc.free(state_path);
    const rules_path = try std.fs.path.join(alloc, &.{ root, "rules.json" });
    defer alloc.free(rules_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);
    const stimulus_path = try std.fs.path.join(alloc, &.{ root, "stimulus.json" });
    defer alloc.free(stimulus_path);

    try writeStage3Config(config_path);
    try writeTestText(secrets_path, "{\"hue:clip_v2\":\"stage3-fixture-credential\"}");
    try writeStage3SimState(alloc, state_path, false, false, true, 10);
    try writeStage3Rules(rules_path);
    try writeSimClock(clock_path, 1_000, stage3_utc_base);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .sim_stimulus_path = stimulus_path,
        .rules_path = rules_path,
        .refresh_interval_ms = 1_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer rt.deinit();

    // Motion true + low lux fires the rule.
    try writeStage3SimState(alloc, state_path, false, true, true, 10);
    try writeSimClock(clock_path, 6_000, stage3_utc_base + 5_000);
    try rt.stepOnce();
    try std.testing.expect(try simLampOn(alloc, state_path));

    // Motion false arms the release.
    try writeStage3SimState(alloc, state_path, true, false, true, 10);
    try writeSimClock(clock_path, 7_000, stage3_utc_base + 6_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));

    // Human command through the shared pipeline cancels ownership/pending release.
    const lamp_id = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?.id;
    var human_cmd: [16]u8 = @splat(0);
    human_cmd[15] = 0x42;
    const human_outcome = try rt.engine.submitCommand(core.CommandRequest.absolute(
        core.Actor.localOwner(),
        human_cmd,
        lamp_id,
        .{ .boolean = false },
        null,
        rt.engine.clock.mono_ms + 5_000,
    ));
    try std.testing.expectEqual(core.CommandStatus.accepted, human_outcome.status);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));
    try std.testing.expect(!try simLampOn(alloc, state_path));
    const commands_before = try dbCount(rt, "SELECT count(*) FROM commands;");
    try writeSimClock(clock_path, 140_000, stage3_utc_base + 140_000);
    try writeStage3SimState(alloc, state_path, false, false, true, 10);
    try rt.stepOnce();
    try std.testing.expect(!try simLampOn(alloc, state_path));
    try std.testing.expectEqual(commands_before, try dbCount(rt, "SELECT count(*) FROM commands;"));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));

    // Stale/unavailable occupancy injected through deterministic stimulus does
    // not count as absence: the pending release never fires.
    try writeStage3SimState(alloc, state_path, true, true, true, 10);
    try writeSimClock(clock_path, 141_000, stage3_utc_base + 141_000);
    try rt.stepOnce();
    try std.testing.expect(try simLampOn(alloc, state_path));
    try writeStage3SimState(alloc, state_path, true, false, true, 10);
    try writeSimClock(clock_path, 142_000, stage3_utc_base + 142_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));
    try writeTestText(stimulus_path, "{\"seq\":1,\"ops\":[{\"capability\":\"motion-1\",\"kind\":\"motion\",\"quality\":\"stale\"}]}");
    try writeSimClock(clock_path, 160_000, stage3_utc_base + 160_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM timers WHERE rule_id = 'hallway';"));
    try std.testing.expect(try simLampOn(alloc, state_path));

    // Explicit override suppresses a fresh rule action and is persisted.
    try writeTestText(stimulus_path, "{}");
    try writeSimClock(clock_path, 170_000, stage3_utc_base + 170_000);
    try rt.setOverride(.{
        .id = "lamp-manual-override",
        .capability_id = lamp_id,
        .owner = "local-owner",
        .version = 1,
        .definition_json = "{\"manual\":true}",
    }, rt.engine.clock);
    try writeStage3SimState(alloc, state_path, false, true, true, 10);
    try writeSimClock(clock_path, 171_000, stage3_utc_base + 171_000);
    try rt.stepOnce();
    try std.testing.expect(!try simLampOn(alloc, state_path));
    const suppressed = rt.rule_engine.lastDecision().?;
    try std.testing.expectEqual(@as(rules.ActionStatus, .skipped_override), suppressed.action_results[0].status);
    try std.testing.expectEqual(@as(core.Reason, .manual_override), suppressed.action_results[0].policy_reason);
}

fn driveHistory(rt: *runtime.Runtime) !st.history.Stats {
    try rt.stepOnce();
    // A summary and a purge can be due together. Give each a writer turn
    // and reap its completion without advancing the simulated clock.
    for (0..2) |_| {
        rt.storage.?.flush();
        try rt.stepOnce();
    }
    return rt.storage.?.historyStats();
}

test "runtime history maintenance builds summaries, purges raw batches and preserves archives" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "homed.secrets" });
    defer alloc.free(secrets_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-state.json" });
    defer alloc.free(state_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);

    try writeStage3Config(config_path);
    try writeTestText(secrets_path, "{\"hue:clip_v2\":\"stage3-fixture-credential\"}");
    try writeStage3SimState(alloc, state_path, false, false, true, 10);
    try writeSimClock(clock_path, 1_000, stage3_utc_base);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .refresh_interval_ms = 0,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 1_000,
        .history_purge_interval_ms = 1_000,
    };
    const rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer rt.deinit();

    const storage = rt.storage.?;
    try storage.putArchiveJob(.{
        .id = "archive-history",
        .stream = "events",
        .day_utc = "2023-11-14",
        .part = 1,
        .range_start_seq = 0,
        .range_end_seq = 0,
        .byte_length = 12,
        .row_count = 1,
        .sha256_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .status = .verified,
        .spool_path = "",
        .receipt_json = "{\"ok\":true}",
        .created_utc_ms = stage3_utc_base,
        .updated_utc_ms = stage3_utc_base,
    });
    _ = try storage.appendArchiveRecord(.{
        .stream = "events",
        .kind = "history-test",
        .utc_ms = stage3_utc_base,
        .payload_json = "{\"x\":1}",
    });
    _ = try storage.appendEvent(.{ .utc_ms = stage3_utc_base, .kind = "history.test" });

    try writeSimClock(clock_path, 3_000, stage3_utc_base + 2_000);
    var stats = try driveHistory(rt);
    try std.testing.expect(stats.summary_rebuilds >= 1);
    try std.testing.expect(stats.hourly_summaries >= 1);
    try std.testing.expectEqual(@as(u64, 0), stats.dirty_buckets);
    try std.testing.expect(stats.raw_rows >= 1);
    try std.testing.expect(stats.semantic_events >= 1);

    const forty_days_ms: u64 = 40 * 24 * 60 * 60 * 1000;
    try writeSimClock(clock_path, 4_000, stage3_utc_base + forty_days_ms);
    stats = try driveHistory(rt);
    try std.testing.expect(stats.purge_runs >= 2);
    try std.testing.expect(stats.purged_raw_rows >= 1);
    try std.testing.expectEqual(@as(u64, 0), stats.raw_rows);
    try std.testing.expect(stats.semantic_events >= 1);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM archive_jobs WHERE id = 'archive-history' AND status = 'verified' AND receipt_json = '{\"ok\":true}';"));
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM archive_records WHERE payload_json = '{\"x\":1}';"));
}

fn prepareRetention(home: *TestHome) !void {
    try home.prepare();
    home.options.config_path = null; // No driver writes competing with maintenance.
    home.options.history_purge_interval_ms = 10_000;
}

fn restartRetention(home: *TestHome, elapsed_ms: u64) !*runtime.Runtime {
    // UTC survives a reboot, process uptime does not.
    try writeSimClock(home.options.sim_clock_path.?, 1_000, stage3_utc_base + elapsed_ms);
    return home.start();
}

const expired_events_sql = "SELECT count(*) FROM events WHERE kind = 'history.expired';";

fn seedExpiredEvents(rt: *runtime.Runtime, count: usize) !void {
    const storage = rt.storage.?;
    const requests = try std.testing.allocator.alloc(st.Request, count);
    defer std.testing.allocator.free(requests);
    {
        defer storage.flush();
        for (requests, 0..) |*request, i| {
            request.* = .{ .op = .{ .event = .{ .utc_ms = i + 1, .kind = "history.expired" } } };
            try storage.submit(request);
        }
    }
    try std.testing.expectEqual(@as(i64, @intCast(count)), try dbCount(rt, expired_events_sql));
}

test "runtime history maintenance short boots cannot postpone the first purge" {
    var home = TestHome.init();
    defer home.deinit();
    try prepareRetention(&home);
    {
        const rt = try home.start();
        defer rt.deinit();
        try seedExpiredEvents(rt, 1);
        // Shut down before even the first tick. Startup must anchor the schedule.
    }
    for ([_]u64{ 3_000, 6_000, 9_999 }) |elapsed_ms| {
        const rt = try restartRetention(&home, elapsed_ms);
        defer rt.deinit();
        try std.testing.expectEqual(@as(u64, 0), (try driveHistory(rt)).purge_runs);
        try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, expired_events_sql));
    }
    const rt = try restartRetention(&home, 10_001);
    defer rt.deinit();
    const stats = try driveHistory(rt);
    try std.testing.expectEqual(@as(u64, 1), stats.purge_runs);
    try std.testing.expectEqual(stage3_utc_base + 10_001, stats.last_purge_utc_ms);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, expired_events_sql));
}

test "runtime history maintenance resumes the remaining interval from a durable purge" {
    var home = TestHome.init();
    defer home.deinit();
    try prepareRetention(&home);
    {
        // An existing database can have a committed purge but no startup schedule.
        home.options.history_purge_interval_ms = 0;
        const rt = try home.start();
        defer rt.deinit();
        _ = try rt.storage.?.purgeHistory(.{ .now_ms = stage3_utc_base });
        try seedExpiredEvents(rt, 1);
    }
    home.options.history_purge_interval_ms = 10_000;
    const rt = try restartRetention(&home, 9_000);
    defer rt.deinit();
    try writeSimClock(home.options.sim_clock_path.?, 1_999, stage3_utc_base + 9_999);
    const before = try driveHistory(rt);
    try std.testing.expectEqual(@as(u64, 1), before.purge_runs);
    try std.testing.expectEqual(stage3_utc_base, before.last_purge_utc_ms);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, expired_events_sql));
    try writeSimClock(home.options.sim_clock_path.?, 2_000, stage3_utc_base + 10_000);
    const after = try driveHistory(rt);
    try std.testing.expectEqual(@as(u64, 2), after.purge_runs);
    try std.testing.expectEqual(stage3_utc_base + 10_000, after.last_purge_utc_ms);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, expired_events_sql));
}

test "runtime history maintenance zero interval disables even an overdue purge" {
    var home = TestHome.init();
    defer home.deinit();
    try prepareRetention(&home);
    {
        const rt = try home.start();
        defer rt.deinit();
        try seedExpiredEvents(rt, 1);
    }
    home.options.history_purge_interval_ms = 0;
    const rt = try restartRetention(&home, 20_000);
    defer rt.deinit();
    try writeSimClock(home.options.sim_clock_path.?, 21_000, stage3_utc_base + 40_000);
    try std.testing.expectEqual(@as(u64, 0), (try driveHistory(rt)).purge_runs);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, expired_events_sql));
}

test "runtime history maintenance continues a bounded purge before the next interval" {
    var home = TestHome.init();
    defer home.deinit();
    try prepareRetention(&home);
    const rt = try home.start();
    defer rt.deinit();
    const batch = st.history.default_purge_batch;
    try seedExpiredEvents(rt, batch + 1);
    try writeSimClock(home.options.sim_clock_path.?, 11_000, stage3_utc_base + 10_000);
    const first = try driveHistory(rt);
    try std.testing.expectEqual(@as(u64, 1), first.purge_runs);
    try std.testing.expectEqual(@as(u64, batch), first.purged_semantic_rows);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, expired_events_sql));
    try writeSimClock(home.options.sim_clock_path.?, 12_000, stage3_utc_base + 11_000);
    const second = try driveHistory(rt);
    try std.testing.expectEqual(@as(u64, 2), second.purge_runs);
    try std.testing.expectEqual(@as(u64, batch + 1), second.purged_semantic_rows);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, expired_events_sql));
}

test "runtime history maintenance queues one purge without waiting for a locked writer" {
    var home = TestHome.init();
    defer home.deinit();
    try prepareRetention(&home);
    const rt = try home.start();
    defer rt.deinit();
    try seedExpiredEvents(rt, 1);
    const storage = rt.storage.?;
    {
        var blocker = try st.sqlite.Db.open(storage.path_z, st.sqlite.SQLITE_OPEN_READWRITE, 100);
        defer blocker.close();
        try blocker.exec("BEGIN IMMEDIATE;");
        try home.tick(rt, 10_000);
        try home.tick(rt, 10_001);
        try std.testing.expectEqual(@as(usize, 1), storage.stats().pending_ops);
        try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, expired_events_sql));
    }
    const stats = try driveHistory(rt);
    try std.testing.expectEqual(@as(u64, 1), stats.purge_runs);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, expired_events_sql));
}

test "runtime history maintenance retries a failed purge without advancing the durable run" {
    var home = TestHome.init();
    defer home.deinit();
    try prepareRetention(&home);
    const rt = try home.start();
    defer rt.deinit();
    try seedExpiredEvents(rt, 1);
    const storage = rt.storage.?;
    storage.setInjectedFailure(.disk_full);
    {
        defer storage.setInjectedFailure(.none);
        try writeSimClock(home.options.sim_clock_path.?, 11_000, stage3_utc_base + 10_000);
        const failed = try driveHistory(rt);
        try std.testing.expectEqual(@as(u64, 1), storage.stats().durability_failures);
        try std.testing.expectEqual(@as(u64, 0), failed.purge_runs);
        try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, expired_events_sql));
    }
    try writeSimClock(home.options.sim_clock_path.?, 12_000, stage3_utc_base + 11_000);
    const retried = try driveHistory(rt);
    try std.testing.expectEqual(@as(u64, 1), retried.purge_runs);
    try std.testing.expectEqual(stage3_utc_base + 11_000, retried.last_purge_utc_ms);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, expired_events_sql));
}

test "simulator event stream reports updated Hue resources and button edges" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-update-state.json" });
    defer alloc.free(state_path);
    const initial =
        \\{"version":1,"writes":0,"hue":{"bridge_name":"Update Bridge","lights":[{"id":"lamp-1","device_id":"dev-lamp-1","name":"Lamp","on":false,"brightness":50,"mirek":350,"xy":[0.4573,0.41]}],"sensors":[{"kind":"motion","id":"motion-1","device_id":"dev-motion-1","name":"Motion","motion":false,"motion_valid":true},{"kind":"light_level","id":"lux-1","device_id":"dev-motion-1","name":"Lux","light_level":10},{"kind":"button","id":"button-1","device_id":"dev-button-1","name":"Button","button_event":"initial_press","updated":"2023-11-14T22:13:20Z"}]}}
    ;
    try writeTestText(state_path, initial);
    var sim = try runtime_release.Simulator.open(alloc, std.testing.io, state_path);
    defer sim.deinit(alloc);
    var transport = sim.transport();
    var resp: h.TransportResponse = undefined;

    try transport.send(.{ .key = "GET /clip/v2/resource" }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try transport.send(.{ .key = "GET /eventstream/clip/v2" }, &resp);
    try std.testing.expectEqual(@as(u16, 204), resp.status);

    const updated =
        \\{"version":1,"writes":0,"hue":{"bridge_name":"Update Bridge","lights":[{"id":"lamp-1","device_id":"dev-lamp-1","name":"Lamp","on":false,"brightness":50,"mirek":350,"xy":[0.4573,0.41]}],"sensors":[{"kind":"motion","id":"motion-1","device_id":"dev-motion-1","name":"Motion","motion":true,"motion_valid":true},{"kind":"light_level","id":"lux-1","device_id":"dev-motion-1","name":"Lux","light_level":25},{"kind":"button","id":"button-1","device_id":"dev-button-1","name":"Button","button_event":"short_press","updated":"2023-11-14T22:13:21Z"}]}}
    ;
    try writeTestText(state_path, updated);
    try transport.send(.{ .key = "GET /eventstream/clip/v2" }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"type\":\"update\"") != null);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"motion-1\"") != null);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"light_level\":25") != null);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"short_press\"") != null);
    try transport.send(.{ .key = "GET /eventstream/clip/v2" }, &resp);
    try std.testing.expectEqual(@as(u16, 204), resp.status);

    const invalid =
        \\{"version":1,"writes":0,"hue":{"bridge_name":"Update Bridge","lights":[{"id":"lamp-1","device_id":"dev-lamp-1","name":"Lamp","on":false,"brightness":50,"mirek":350,"xy":[0.4573,0.41]}],"sensors":[{"kind":"motion","id":"motion-1","device_id":"dev-motion-1","name":"Motion","motion":true,"motion_valid":false},{"kind":"light_level","id":"lux-1","device_id":"dev-motion-1","name":"Lux","light_level":25},{"kind":"button","id":"button-1","device_id":"dev-button-1","name":"Button","button_event":"short_press","updated":"2023-11-14T22:13:21Z"}]}}
    ;
    try writeTestText(state_path, invalid);
    try transport.send(.{ .key = "GET /eventstream/clip/v2" }, &resp);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expect(std.mem.find(u8, resp.body, "\"motion_valid\":false") != null);
    try transport.send(.{ .key = "GET /eventstream/clip/v2" }, &resp);
    try std.testing.expectEqual(@as(u16, 204), resp.status);
}

test "runtime validates rule scenes and rejects unknown capability references on save" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "secrets.json" });
    defer alloc.free(secrets_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-state.json" });
    defer alloc.free(state_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);
    try writeStage3Config(config_path);
    try writeTestText(secrets_path, "{\"hue:clip_v2\":\"stage3-fixture-credential\"}");
    try writeStage3SimState(alloc, state_path, false, false, true, 10);
    try writeSimClock(clock_path, 1_000, stage3_utc_base);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const base_options: runtime_release.Options = .{
        .socket_dir = root,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .refresh_interval_ms = 1_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };

    const bad_rule_json = try std.fs.path.join(alloc, &.{ root, "bad-rule.json" });
    defer alloc.free(bad_rule_json);
    try writeTestText(bad_rule_json,
        \\{"rules":[{"v":1,"id":"bad-ref","when":{"cap":"missing-1","becomes":true},"then":[{"cap":"lamp-1","set":true}]}]}
    );
    const bad_db = try std.fs.path.join(alloc, &.{ root, "bad.db" });
    defer alloc.free(bad_db);
    var bad_options = base_options;
    bad_options.db_path = bad_db;
    bad_options.rules_path = bad_rule_json;
    try std.testing.expectError(error.InvalidConfig, runtime_release.Runtime.init(alloc, std.testing.io, &env, bad_options));

    const bad_scene_json = try std.fs.path.join(alloc, &.{ root, "bad-scene.json" });
    defer alloc.free(bad_scene_json);
    try writeTestText(bad_scene_json,
        \\{"scenes":[{"id":"bad-scene","steps":[{"cap":"missing-1","set":true}]}],"rules":[{"v":1,"id":"uses-scene","when":{"cap":"motion-1","becomes":true},"then":[{"scene":"bad-scene"}]}]}
    );
    const bad_scene_db = try std.fs.path.join(alloc, &.{ root, "bad-scene.db" });
    defer alloc.free(bad_scene_db);
    var bad_scene_options = base_options;
    bad_scene_options.db_path = bad_scene_db;
    bad_scene_options.rules_path = bad_scene_json;
    try std.testing.expectError(error.InvalidConfig, runtime_release.Runtime.init(alloc, std.testing.io, &env, bad_scene_options));

    const scene_json = try std.fs.path.join(alloc, &.{ root, "scene-rules.json" });
    defer alloc.free(scene_json);
    try writeTestText(scene_json,
        \\{"scenes":[{"id":"lamp-scene","steps":[{"cap":"lamp-1","set":true}]}],"rules":[{"v":1,"id":"scene-rule","when":{"cap":"motion-1","becomes":true},"then":[{"scene":"lamp-scene"}]}]}
    );
    const scene_db = try std.fs.path.join(alloc, &.{ root, "scene.db" });
    defer alloc.free(scene_db);
    var scene_options = base_options;
    scene_options.db_path = scene_db;
    scene_options.rules_path = scene_json;
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, scene_options);
    defer rt.deinit();
    try writeStage3SimState(alloc, state_path, false, true, true, 10);
    try writeSimClock(clock_path, 6_000, stage3_utc_base + 5_000);
    try rt.stepOnce();
    try std.testing.expect(try simLampOn(alloc, state_path));
    const decision = rt.rule_engine.lastDecision().?;
    try std.testing.expectEqualStrings("scene-rule", decision.ruleIdText());
    try std.testing.expectEqual(@as(rules.DecisionOutcome, .fired), decision.outcome);
    var saw_scene_step = false;
    var saw_scene_summary = false;
    for (decision.action_results) |result| {
        if (result.kind == .scene_step and std.mem.eql(u8, result.capText(), "lamp-1")) {
            try std.testing.expectEqual(@as(?core.CommandStatus, .confirmed), result.command_status);
            saw_scene_step = true;
        }
        if (result.kind == .scene and std.mem.eql(u8, result.sceneText(), "lamp-scene")) {
            try std.testing.expectEqual(rules.ActionStatus.accepted, result.status);
            saw_scene_summary = true;
        }
    }
    try std.testing.expect(saw_scene_step and saw_scene_summary);
}

// ---------------------------------------------------------------------------
// Stage 4 integration: Somfy and Daikin deterministic simulators and runtime.

const stage4_somfy_state_json =
    \\{
    \\  "version": 1,
    \\  "writes": 0,
    \\  "somfy": {
    \\    "gateway": {
    \\      "gateway_id": "tahoma-fixture-001",
    \\      "model": "TaHoma Switch",
    \\      "firmware": "2025.1.1",
    \\      "developer_mode": true,
    \\      "expected_token": "tahoma-dev-token-fixture-01"
    \\    },
    \\    "listener": {"id": "listener-1", "ttl_ms": 5000},
    \\    "covers": [
    \\      {
    \\        "device_url": "io://1234-5678-9012/1000001",
    \\        "label": "Living room shutter",
    \\        "ui_class": "RollerShutter",
    \\        "controllable_name": "io:RollerShutterGenericIOComponent",
    \\        "oid": "1234-5678-9012",
    \\        "feedback": true,
    \\        "position": 30
    \\      },
    \\      {
    \\        "device_url": "rts://1234-5678-9012/2000002",
    \\        "label": "Kitchen blind",
    \\        "ui_class": "RollerShutter",
    \\        "controllable_name": "rts:RollerShutterRTSComponent",
    \\        "oid": "1234-5678-9012",
    \\        "feedback": false
    \\      }
    \\    ],
    \\    "events": [
    \\      {
    \\        "id": "evt-1",
    \\        "name": "DeviceStateUpdate",
    \\        "deviceURL": "io://1234-5678-9012/1000001",
    \\        "states": [{"name": "core:PositionState", "value": 80}]
    \\      }
    \\    ]
    \\  }
    \\}
;

const stage4_daikin_state_json =
    \\{
    \\  "version": 1,
    \\  "writes": 0,
    \\  "daikin": {
    \\    "unit": {
    \\      "model": "FTXM25R",
    \\      "firmware": "1.2.3",
    \\      "controller": "BRP069B41",
    \\      "outdoor_group": "OUT-1",
    \\      "power": false,
    \\      "mode": "heat",
    \\      "target_tenths": 220,
    \\      "fan": "auto",
    \\      "measured_tenths": 215,
    \\      "active": false,
    \\      "lockout": false,
    \\      "protect": "none",
    \\      "shum": 0,
    \\      "dt1": "22.0",
    \\      "dt2": "M",
    \\      "dt3": "22.0",
    \\      "dt4": "22.0",
    \\      "dh1": 0,
    \\      "dh2": 0,
    \\      "dh3": 0,
    \\      "dh4": 0,
    \\      "swing": "on",
    \\      "f_rate": 0
    \\    },
    \\    "group_mode": "heat",
    \\    "members": [
    \\      {"unit_id": "unit-living", "room": "Living room", "mode": "off"},
    \\      {"unit_id": "unit-bed", "room": "Bedroom", "mode": "off"}
    \\    ]
    \\  }
    \\}
;

test "simulator serves Somfy gateway covers listener events writes and faults" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const state_path = try std.fs.path.join(alloc, &.{ root, "somfy-state.json" });
    defer alloc.free(state_path);
    try writeTestText(state_path, stage4_somfy_state_json);

    var sim = try runtime_release.Simulator.open(alloc, std.testing.io, state_path);
    defer sim.deinit(alloc);
    var transport = sim.transport();
    var response: h.TransportResponse = undefined;

    const token = "tahoma-dev-token-fixture-01";
    sim.setActiveSecret(token);
    try transport.send(.{ .key = "GET /api/gateway" }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try transport.send(.{
        .key = "GET /api/gateway",
        .headers = &.{.{ .name = "Authorization", .value = "Bearer wrong-token" }},
    }, &response);
    try std.testing.expectEqual(@as(u16, 401), response.status);
    sim.setActiveSecret("");
    try transport.send(.{ .key = "GET /api/gateway" }, &response);
    try std.testing.expectEqual(@as(u16, 401), response.status);
    try transport.send(.{
        .key = "GET /api/gateway",
        .headers = &.{.{ .name = "aUtHoRiZaTiOn", .value = "Bearer " ++ token }},
    }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expect(std.mem.find(u8, response.body, "\"gatewayId\":\"tahoma-fixture-001\"") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "\"developerMode\":true") != null);

    try transport.send(.{ .key = "GET /setup/devices" }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expect(std.mem.find(u8, response.body, "io://1234-5678-9012/1000001") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "rts://1234-5678-9012/2000002") != null);

    try transport.send(.{ .key = "GET /setup/devices/io%3A%2F%2F1234-5678-9012%2F1000001/states" }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expect(std.mem.find(u8, response.body, "\"core:PositionState\"") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "30") != null);

    try transport.send(.{
        .key = "POST /setup/devices/io%3A%2F%2F1234-5678-9012%2F1000001/commands",
        .body = "{\"actions\":[{\"commands\":[{\"name\":\"setClosure\",\"parameters\":[20]}]}]}",
    }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqual(@as(u64, 1), sim.writeCount());

    try transport.send(.{ .key = "GET /setup/devices/io%3A%2F%2F1234-5678-9012%2F1000001/states" }, &response);
    try std.testing.expect(std.mem.find(u8, response.body, "80") != null);

    try transport.send(.{
        .key = "POST /setup/devices/rts%3A%2F%2F1234-5678-9012%2F2000002/commands",
        .body = "{\"actions\":[{\"commands\":[{\"name\":\"setClosure\",\"parameters\":[10]}]}]}",
    }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqual(@as(u64, 2), sim.writeCount());

    try transport.send(.{ .key = "POST /api/events/register", .body = "" }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expect(std.mem.find(u8, response.body, "\"id\":\"listener-1\"") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "\"expiresInMs\":5000") != null);

    try transport.send(.{ .key = "GET /api/events/listener-1/fetch" }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expect(std.mem.find(u8, response.body, "\"evt-1\"") != null);

    try transport.send(.{ .key = "GET /api/events/listener-1/fetch" }, &response);
    try std.testing.expectEqual(@as(u16, 204), response.status);

    // A denied write status and a timeout after applying the write once.
    const denied_state = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"writes":0,"somfy":{{"gateway":{{"gateway_id":"tahoma-fixture-001","model":"TaHoma Switch","developer_mode":true}},"covers":[{{"device_url":"io://1234-5678-9012/1000001","label":"Living room shutter","position":30}}],"faults":[{{"operation":"command","kind":"status","status":403}}]}}}}
    , .{});
    defer alloc.free(denied_state);
    try writeTestText(state_path, denied_state);
    try transport.send(.{
        .key = "POST /setup/devices/io%3A%2F%2F1234-5678-9012%2F1000001/commands",
        .body = "{\"actions\":[{\"commands\":[{\"name\":\"setClosure\",\"parameters\":[20]}]}]}",
    }, &response);
    try std.testing.expectEqual(@as(u16, 403), response.status);
    try std.testing.expectEqual(@as(u64, 0), sim.writeCount());

    const timeout_state = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"writes":0,"somfy":{{"gateway":{{"gateway_id":"tahoma-fixture-001","model":"TaHoma Switch","developer_mode":true}},"covers":[{{"device_url":"io://1234-5678-9012/1000001","label":"Living room shutter","position":30}}],"faults":[{{"operation":"command","kind":"timeout_after_write"}}]}}}}
    , .{});
    defer alloc.free(timeout_state);
    try writeTestText(state_path, timeout_state);
    try std.testing.expectError(error.Timeout, transport.send(.{
        .key = "POST /setup/devices/io%3A%2F%2F1234-5678-9012%2F1000001/commands",
        .body = "{\"actions\":[{\"commands\":[{\"name\":\"setClosure\",\"parameters\":[20]}]}]}",
    }, &response));
    try std.testing.expectEqual(@as(u64, 1), sim.writeCount());
    const persisted = try readTestText(alloc, state_path);
    defer alloc.free(persisted);
    try std.testing.expect(std.mem.find(u8, persisted, "\"writes\":1") != null);
}

test "simulator serves Daikin local and cloud reversible unit protocol with preservation and faults" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const state_path = try std.fs.path.join(alloc, &.{ root, "daikin-state.json" });
    defer alloc.free(state_path);
    try writeTestText(state_path, stage4_daikin_state_json);

    var sim = try runtime_release.Simulator.open(alloc, std.testing.io, state_path);
    defer sim.deinit(alloc);
    var transport = sim.transport();
    var response: h.TransportResponse = undefined;

    try transport.send(.{ .key = "GET /aircon/get_model_info" }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expect(std.mem.find(u8, response.body, "model=FTXM25R") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "sw=1.2.3") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "controller=BRP069B41") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "outdoor_group=OUT-1") != null);

    try transport.send(.{ .key = "GET /aircon/get_control_info" }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expect(std.mem.find(u8, response.body, "pow=0") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "stemp=22.0") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "swing=on") != null);

    try transport.send(.{ .key = "GET /aircon/get_sensor_info" }, &response);
    try std.testing.expect(std.mem.find(u8, response.body, "htemp=21.5") != null);

    try transport.send(.{ .key = "GET /aircon/get_group_info" }, &response);
    try std.testing.expect(std.mem.find(u8, response.body, "members=unit-living:Living room:off;unit-bed:Bedroom:off") != null);

    const write_body =
        "pow=1&mode=heat&stemp=23.0&fan=low&shum=0&dt1=22.0&dt2=M&dt3=22.0&dt4=22.0&dh1=0&dh2=0&dh3=0&dh4=0&swing=on&f_rate=0&active=0&lockout=0&protect=none";
    try transport.send(.{ .key = "PUT /aircon/set_control_info", .body = write_body }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("ret=OK", response.body);
    try std.testing.expectEqual(@as(u64, 1), sim.writeCount());

    try transport.send(.{ .key = "GET /aircon/get_control_info" }, &response);
    try std.testing.expect(std.mem.find(u8, response.body, "pow=1") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "stemp=23.0") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "fan=low") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "swing=on") != null);

    // Cloud endpoints share the same deterministic unit state.
    try transport.send(.{ .key = "GET /onecta/v1/model_info" }, &response);
    try std.testing.expect(std.mem.find(u8, response.body, "model=FTXM25R") != null);
    try transport.send(.{ .key = "PUT /onecta/v1/mode", .body = "mode=off" }, &response);
    try std.testing.expectEqualStrings("ret=OK", response.body);
    try transport.send(.{ .key = "PUT /onecta/v1/temperature", .body = "stemp=21.5" }, &response);
    try std.testing.expectEqualStrings("ret=OK", response.body);
    try transport.send(.{ .key = "PUT /onecta/v1/fan", .body = "fan=high" }, &response);
    try std.testing.expectEqualStrings("ret=OK", response.body);
    try transport.send(.{ .key = "GET /onecta/v1/control_info" }, &response);
    try std.testing.expect(std.mem.find(u8, response.body, "pow=0") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "stemp=21.5") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "fan=high") != null);
    try std.testing.expectEqual(@as(u64, 4), sim.writeCount());

    // Fault injection with skip and timeout_after_write.
    const fault_state = try std.fmt.allocPrint(alloc,
        \\{{"version":1,"writes":0,"daikin":{{"unit":{{"model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","power":false,"mode":"heat","target_tenths":220,"fan":"auto","swing":"on"}},"group_mode":"heat","members":[{{"unit_id":"unit-living","room":"Living room","mode":"off"}}],"faults":[{{"operation":"get_control","kind":"timeout","skip":1}},{{"operation":"set_control","kind":"timeout_after_write"}}]}}}}
    , .{});
    defer alloc.free(fault_state);
    try writeTestText(state_path, fault_state);
    try transport.send(.{ .key = "GET /aircon/get_control_info" }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectError(error.Timeout, transport.send(.{ .key = "GET /aircon/get_control_info" }, &response));
    try std.testing.expectError(error.Timeout, transport.send(.{ .key = "PUT /aircon/set_control_info", .body = write_body }, &response));
    try std.testing.expectEqual(@as(u64, 1), sim.writeCount());
    try transport.send(.{ .key = "GET /aircon/get_control_info" }, &response);
    try std.testing.expect(std.mem.find(u8, response.body, "stemp=23.0") != null);
}

fn stage4Capability(rt: *runtime_release.Runtime, external_device: []const u8, kind: h.Kind) ?*core.state.Capability {
    for (rt.engine.state.capabilities.items) |*capability| {
        if (capability.tombstoned or capability.kind != kind) continue;
        const device = rt.engine.state.deviceById(capability.device_id) orelse continue;
        if (!std.mem.eql(u8, device.external_id, external_device)) continue;
        if (!std.mem.eql(u8, capability.endpoint, "main")) continue;
        return capability;
    }
    return null;
}

fn stage4Command(
    rt: *runtime_release.Runtime,
    command_text: []const u8,
    capability: *core.state.Capability,
    value: h.Value,
) !core.CommandOutcome {
    var command_id: [16]u8 = undefined;
    _ = runtime_release.decodeCommandId(command_text, &command_id);
    const request = core.CommandRequest.absolute(
        core.Actor.localOwner(),
        command_id,
        capability.id,
        value,
        capability.state.revision,
        rt.clock_view.mono_ms + 30_000,
    );
    const outcome = try rt.engine.submitCommand(request);
    try rt.stepOnce();
    if (rt.engine.getCommandOutcome(core.Actor.localOwner().principal, command_id)) |latest| return latest;
    return outcome;
}

fn stage4StateInt(alloc: std.mem.Allocator, path: []const u8, field_path: []const []const u8) !i64 {
    const text = try readTestText(alloc, path);
    defer alloc.free(text);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, text, .{});
    defer parsed.deinit();
    var current = parsed.value;
    for (field_path) |field| {
        current = switch (current) {
            .object => |object| object.get(field) orelse return error.TestUnexpectedResult,
            else => return error.TestUnexpectedResult,
        };
    }
    return switch (current) {
        .integer => |value| value,
        else => error.TestUnexpectedResult,
    };
}

const stage4_somfy_runtime_state =
    \\{
    \\  "version": 1,
    \\  "writes": 0,
    \\  "somfy": {
    \\    "gateway": {
    \\      "gateway_id": "tahoma-fixture-001",
    \\      "model": "TaHoma Switch",
    \\      "firmware": "2025.1.1",
    \\      "developer_mode": true,
    \\      "expected_token": "tahoma-dev-token-fixture-01"
    \\    },
    \\    "listener": {"id": "listener-1", "ttl_ms": 5000},
    \\    "covers": [
    \\      {
    \\        "device_url": "io://1234-5678-9012/1000001",
    \\        "label": "Living room shutter",
    \\        "ui_class": "RollerShutter",
    \\        "controllable_name": "io:RollerShutterGenericIOComponent",
    \\        "oid": "1234-5678-9012",
    \\        "feedback": true,
    \\        "position": 30
    \\      },
    \\      {
    \\        "device_url": "rts://1234-5678-9012/2000002",
    \\        "label": "Kitchen blind",
    \\        "ui_class": "RollerShutter",
    \\        "controllable_name": "rts:RollerShutterRTSComponent",
    \\        "oid": "1234-5678-9012",
    \\        "feedback": false
    \\      }
    \\    ],
    \\    "events": [
    \\      {
    \\        "id": "evt-1",
    \\        "name": "DeviceStateUpdate",
    \\        "deviceURL": "io://1234-5678-9012/1000001",
    \\        "states": [{"name": "core:PositionState", "value": 80}]
    \\      }
    \\    ]
    \\  }
    \\}
;

test "runtime hosts Somfy simulator covers events RTS uncertainty faults and restart" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "homed.secrets" });
    defer alloc.free(secrets_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "somfy-state.json" });
    defer alloc.free(state_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);

    try writeTestText(config_path,
        \\[
        \\  {
        \\    "integration": "somfy",
        \\    "external_id": "tahoma-fixture-001",
        \\    "endpoint": "192.0.2.20",
        \\    "port": 8443,
        \\    "secret_scope": "somfy",
        \\    "secret_key": "developer_token",
        \\    "settings": {"gatewayid":"tahoma-fixture-001","model":"TaHomaSwitch","dm":"1"}
        \\  }
        \\]
    );
    try writeTestText(secrets_path, "{\"somfy:developer_token\":\"tahoma-dev-token-fixture-01\"}");
    try writeTestText(state_path, stage4_somfy_runtime_state);
    try writeSimClock(clock_path, 1_000, 1_700_000_000_000);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer rt.deinit();

    const io_cap = stage4Capability(rt, "io://1234-5678-9012/1000001", .cover_position) orelse return error.TestUnexpectedResult;
    const rts_cap = stage4Capability(rt, "rts://1234-5678-9012/2000002", .cover_position) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?i64, 30), io_cap.state.reported.?.integer);
    try std.testing.expectEqual(h.Quality.confirmed, io_cap.state.quality);
    try std.testing.expect(io_cap.state.observed_utc_ms > 0);
    try std.testing.expect(rts_cap.state.reported == null);

    // Poll registers the listener and consumes the initial gateway event.
    try writeSimClock(clock_path, 2_000, 1_700_000_001_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 80), io_cap.state.reported.?.integer);
    try std.testing.expectEqual(@as(i64, 1), try stage4StateInt(alloc, state_path, &.{ "somfy", "fetch_requests" }));
    try std.testing.expectEqual(@as(i64, 0), try stage4StateInt(alloc, state_path, &.{ "somfy", "rate_violations" }));

    // A second event at the one-second fetch boundary remains rate-limited.
    try writeTestText(state_path,
        \\{"version":1,"writes":0,"somfy":{"gateway":{"gateway_id":"tahoma-fixture-001","model":"TaHoma Switch","developer_mode":true},"listener":{"id":"listener-1","ttl_ms":5000,"active":true,"expires_mono_ms":7000},"covers":[{"device_url":"io://1234-5678-9012/1000001","label":"Living room shutter","feedback":true,"position":80},{"device_url":"rts://1234-5678-9012/2000002","label":"Kitchen blind","controllable_name":"rts:RollerShutterRTSComponent","feedback":false}],"events":[{"id":"evt-2","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/1000001","states":[{"name":"core:PositionState","value":50}]}]}}
    );
    try writeSimClock(clock_path, 2_500, 1_700_000_001_500);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 80), io_cap.state.reported.?.integer);
    try writeSimClock(clock_path, 3_000, 1_700_000_002_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 50), io_cap.state.reported.?.integer);

    // Expiring the listener renews it and reconciles without a rate violation.
    try writeTestText(state_path,
        \\{"version":1,"writes":0,"somfy":{"gateway":{"gateway_id":"tahoma-fixture-001","model":"TaHoma Switch","developer_mode":true,"expected_token":"tahoma-dev-token-fixture-01"},"listener":{"id":"listener-1","ttl_ms":5000,"active":true,"expires_mono_ms":7000},"covers":[{"device_url":"io://1234-5678-9012/1000001","label":"Living room shutter","feedback":true,"position":50},{"device_url":"rts://1234-5678-9012/2000002","label":"Kitchen blind","controllable_name":"rts:RollerShutterRTSComponent","feedback":false}],"register_requests":1}}
    );
    try writeSimClock(clock_path, 7_500, 1_700_000_006_500);
    try rt.stepOnce();
    try std.testing.expect((try stage4StateInt(alloc, state_path, &.{ "somfy", "register_requests" })) >= 2);
    try std.testing.expectEqual(@as(i64, 0), try stage4StateInt(alloc, state_path, &.{ "somfy", "rate_violations" }));

    // RTS cover_position is submitted but never confirmed without feedback.
    const writes_before_rts = try stage4StateInt(alloc, state_path, &.{ "somfy", "writes" });
    const rts_outcome = try stage4Command(rt, "cmd-somfy-rts", rts_cap, .{ .integer = 60 });
    try std.testing.expectEqual(core.CommandStatus.unknown, rts_outcome.status);
    try std.testing.expect(rts_cap.state.reported == null);
    try std.testing.expectEqual(writes_before_rts + 1, try stage4StateInt(alloc, state_path, &.{ "somfy", "writes" }));

    // A timeout after the possible write is uncertain and never doubles the write.
    try writeTestText(state_path,
        \\{"version":1,"writes":0,"somfy":{"writes":0,"gateway":{"gateway_id":"tahoma-fixture-001","model":"TaHoma Switch","developer_mode":true},"covers":[{"device_url":"io://1234-5678-9012/1000001","label":"Living room shutter","feedback":true,"position":50},{"device_url":"rts://1234-5678-9012/2000002","label":"Kitchen blind","controllable_name":"rts:RollerShutterRTSComponent","feedback":false}],"faults":[{"operation":"command","kind":"timeout_after_write"}]}}
    );
    const writes_before_timeout = try stage4StateInt(alloc, state_path, &.{ "somfy", "writes" });
    const timeout_outcome = try stage4Command(rt, "cmd-somfy-timeout", rts_cap, .{ .integer = 40 });
    try std.testing.expectEqual(core.CommandStatus.unknown, timeout_outcome.status);
    try std.testing.expectEqual(writes_before_timeout + 1, try stage4StateInt(alloc, state_path, &.{ "somfy", "writes" }));

    const gateway =
        \\{"version":1,"writes":0,"somfy":{"writes":0,"gateway":{"gateway_id":"tahoma-fixture-001","model":"TaHoma Switch","developer_mode":true},"covers":[{"device_url":"io://1234-5678-9012/1000001","label":"Living room shutter","feedback":true,"position":50},{"device_url":"rts://1234-5678-9012/2000002","label":"Kitchen blind","controllable_name":"rts:RollerShutterRTSComponent","feedback":false}],"faults":
    ;
    // A generic 403 rejects just this command; the next write can still reach the gateway.
    try writeTestText(state_path, gateway ++
        \\[{"operation":"command","kind":"status","status":403}]}}
    );
    const rejected = try stage4Command(rt, "cmd-somfy-rejected", rts_cap, .{ .integer = 20 });
    try std.testing.expectEqual(core.CommandStatus.failed, rejected.status);
    try std.testing.expectEqual(core.Reason.driver_rejected, rejected.reason);
    try std.testing.expectEqual(@as(i64, 0), try stage4StateInt(alloc, state_path, &.{ "somfy", "writes" }));
    try writeTestText(state_path, gateway ++ "[]}}");
    const accepted = try stage4Command(rt, "cmd-somfy-after-rejection", rts_cap, .{ .integer = 25 });
    try std.testing.expectEqual(core.CommandStatus.unknown, accepted.status);
    try std.testing.expectEqual(@as(i64, 1), try stage4StateInt(alloc, state_path, &.{ "somfy", "writes" }));

    // A 401 requires reauthentication even after the gateway stops rejecting requests.
    try writeTestText(state_path, gateway ++
        \\[{"operation":"command","kind":"status","status":401}]}}
    );
    const denied = try stage4Command(rt, "cmd-somfy-denied", rts_cap, .{ .integer = 30 });
    try std.testing.expectEqual(core.CommandStatus.failed, denied.status);
    try std.testing.expectEqual(core.Reason.driver_error, denied.reason);
    try std.testing.expectEqual(@as(i64, 0), try stage4StateInt(alloc, state_path, &.{ "somfy", "writes" }));
    try writeTestText(state_path, gateway ++ "[]}}");
    const blocked = try stage4Command(rt, "cmd-somfy-needs-reauth", rts_cap, .{ .integer = 70 });
    try std.testing.expectEqual(core.CommandStatus.failed, blocked.status);
    try std.testing.expectEqual(core.Reason.driver_error, blocked.reason);
    try std.testing.expectEqual(@as(i64, 0), try stage4StateInt(alloc, state_path, &.{ "somfy", "writes" }));

    // Restart restores the configured instance, capabilities and observed state.
    try writeTestText(state_path, stage4_somfy_runtime_state);
    var restarted = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer restarted.deinit();
    const restarted_io = stage4Capability(restarted, "io://1234-5678-9012/1000001", .cover_position) orelse return error.TestUnexpectedResult;
    const restarted_rts = stage4Capability(restarted, "rts://1234-5678-9012/2000002", .cover_position) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?i64, 30), restarted_io.state.reported.?.integer);
    try std.testing.expect(restarted_rts.state.reported == null);
}

const stage4_daikin_runtime_state =
    \\{
    \\  "version": 1,
    \\  "writes": 0,
    \\  "daikin": {
    \\    "writes": 0,
    \\    "unit": {
    \\      "model": "FTXM25R",
    \\      "firmware": "1.2.3",
    \\      "controller": "BRP069B41",
    \\      "outdoor_group": "OUT-1",
    \\      "power": false,
    \\      "mode": "heat",
    \\      "target_tenths": 250,
    \\      "fan": "auto",
    \\      "measured_tenths": 215,
    \\      "active": false,
    \\      "lockout": false,
    \\      "protect": "none",
    \\      "shum": 0,
    \\      "dt1": "22.0",
    \\      "dt2": "M",
    \\      "dt3": "22.0",
    \\      "dt4": "22.0",
    \\      "dh1": 0,
    \\      "dh2": 0,
    \\      "dh3": 0,
    \\      "dh4": 0,
    \\      "swing": "on",
    \\      "f_rate": 0
    \\    },
    \\    "group_mode": "heat",
    \\    "members": [
    \\      {"unit_id": "unit-living", "room": "Living room", "mode": "off"},
    \\      {"unit_id": "unit-bed", "room": "Bedroom", "mode": "off"}
    \\    ]
    \\  }
    \\}
;

fn stage4DaikinConfig(external_id: []const u8, group_members: []const u8) ![]u8 {
    return std.fmt.allocPrint(std.testing.allocator,
        \\[
        \\  {{
        \\    "integration": "daikin",
        \\    "external_id": "{s}",
        \\    "endpoint": "192.0.2.20",
        \\    "port": 80,
        \\    "settings": {{
        \\      "protocol": "local_lan",
        \\      "model": "FTXM25R",
        \\      "firmware": "1.2.3",
        \\      "controller": "BRP069B41",
        \\      "outdoor_group": "OUT-1",
        \\      "room": "Living room",
        \\      "enabled": true,
        \\      "min_temperature": 160,
        \\      "max_temperature": 240,
        \\      "local_opt_in": true,
        \\      "group_members": {s}
        \\    }}
        \\  }}
        \\]
    , .{ external_id, group_members });
}

test "runtime hosts Daikin simulator climate bounds one-click conflicts timeout and restart" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "daikin-state.json" });
    defer alloc.free(state_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);

    const config_text = try stage4DaikinConfig("unit-living", "[{\"unit_id\":\"unit-living\",\"room\":\"Living room\",\"outdoor_group\":\"OUT-1\"},{\"unit_id\":\"unit-bed\",\"room\":\"Bedroom\",\"outdoor_group\":\"OUT-1\"}]");
    defer alloc.free(config_text);
    try writeTestText(config_path, config_text);
    try writeTestText(state_path, stage4_daikin_runtime_state);
    try writeSimClock(clock_path, 1_000, 1_700_000_000_000);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer rt.deinit();

    const mode_cap = stage4Capability(rt, "unit-living", .climate_mode) orelse return error.TestUnexpectedResult;
    const temp_cap = stage4Capability(rt, "unit-living", .target_temperature) orelse return error.TestUnexpectedResult;
    const fan_cap = stage4Capability(rt, "unit-living", .fan_mode) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?i64, 250), temp_cap.state.reported.?.integer);
    try std.testing.expectEqual(h.Quality.confirmed, temp_cap.state.quality);
    try std.testing.expect(temp_cap.state.observed_utc_ms > 0);

    // One-click Heat without an approved setpoint is rejected before dispatch.
    const heat_no_setpoint = try stage4Command(rt, "cmd-daikin-heat-no", mode_cap, .{ .symbol = "heat" });
    try std.testing.expectEqual(core.CommandStatus.rejected, heat_no_setpoint.status);
    try std.testing.expectEqual(core.Reason.climate_setpoint_required, heat_no_setpoint.reason);
    try std.testing.expectEqual(@as(i64, 0), try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));

    // Bounds outside the allowed heating interval are rejected; inside is accepted.
    const below = try stage4Command(rt, "cmd-daikin-below", temp_cap, .{ .integer = 150 });
    try std.testing.expectEqual(core.CommandStatus.rejected, below.status);
    try std.testing.expectEqual(core.Reason.climate_restriction, below.reason);
    const above = try stage4Command(rt, "cmd-daikin-above", temp_cap, .{ .integer = 250 });
    try std.testing.expectEqual(core.CommandStatus.rejected, above.status);
    try std.testing.expectEqual(core.Reason.climate_restriction, above.reason);
    try std.testing.expectEqual(@as(i64, 0), try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));

    const inside = try stage4Command(rt, "cmd-daikin-inside", temp_cap, .{ .integer = 220 });
    try std.testing.expectEqual(core.CommandStatus.confirmed, inside.status);
    try std.testing.expectEqual(@as(i64, 1), try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));
    try std.testing.expectEqual(@as(?i64, 220), temp_cap.state.reported.?.integer);

    // Heat and Off use independent controls and confirm through readback.
    const heat = try stage4Command(rt, "cmd-daikin-heat", mode_cap, .{ .symbol = "heat" });
    try std.testing.expectEqual(core.CommandStatus.confirmed, heat.status);
    try std.testing.expectEqual(@as(?i64, 220), temp_cap.state.reported.?.integer);
    const off = try stage4Command(rt, "cmd-daikin-off", mode_cap, .{ .symbol = "off" });
    try std.testing.expectEqual(core.CommandStatus.confirmed, off.status);
    try std.testing.expectEqual(@as(?i64, 220), temp_cap.state.reported.?.integer);

    // Fan mode preserves unrelated fields through the combined write.
    const fan = try stage4Command(rt, "cmd-daikin-fan", fan_cap, .{ .symbol = "low" });
    try std.testing.expectEqual(core.CommandStatus.confirmed, fan.status);
    try std.testing.expectEqual(@as(?[]const u8, "low"), fan_cap.state.reported.?.symbol);
    try std.testing.expectEqual(@as(i64, 4), try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));

    // Unsupported Cool is never converted into Heat or a power cut.
    const writes_before_cool = try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" });
    const cool = try stage4Command(rt, "cmd-daikin-cool", mode_cap, .{ .symbol = "cool" });
    try std.testing.expectEqual(core.CommandStatus.rejected, cool.status);
    try std.testing.expectEqual(core.Reason.climate_unsupported_mode, cool.reason);
    try std.testing.expectEqual(writes_before_cool, try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));

    // Protection and lockout are respected without a physical write.
    try writeTestText(state_path,
        \\{"version":1,"writes":0,"daikin":{"writes":4,"unit":{"model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","power":false,"mode":"heat","target_tenths":220,"fan":"low","measured_tenths":215,"active":false,"lockout":true,"protect":"none","shum":0,"dt1":"22.0","dt2":"M","dt3":"22.0","dt4":"22.0","dh1":0,"dh2":0,"dh3":0,"dh4":0,"swing":"on","f_rate":0},"group_mode":"heat","members":[{"unit_id":"unit-living","room":"Living room","mode":"off"},{"unit_id":"unit-bed","room":"Bedroom","mode":"off"}]}}
    );
    const writes_before_lockout = try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" });
    const locked = try stage4Command(rt, "cmd-daikin-lockout", temp_cap, .{ .integer = 230 });
    try std.testing.expectEqual(core.CommandStatus.failed, locked.status);
    try std.testing.expectEqual(core.Reason.driver_rejected, locked.reason);
    try std.testing.expectEqual(writes_before_lockout, try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));

    // A conflicting shared outdoor mode identifies the other room and does not switch it.
    try writeTestText(state_path,
        \\{"version":1,"writes":0,"daikin":{"writes":4,"unit":{"model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","power":false,"mode":"heat","target_tenths":220,"fan":"low","measured_tenths":215,"active":false,"lockout":false,"protect":"none","shum":0,"dt1":"22.0","dt2":"M","dt3":"22.0","dt4":"22.0","dh1":0,"dh2":0,"dh3":0,"dh4":0,"swing":"on","f_rate":0},"group_mode":"heat","members":[{"unit_id":"unit-living","room":"Living room","mode":"off"},{"unit_id":"unit-bed","room":"Bedroom","mode":"cool"}]}}
    );
    const writes_before_conflict = try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" });
    const conflict = try stage4Command(rt, "cmd-daikin-conflict", mode_cap, .{ .symbol = "heat" });
    try std.testing.expectEqual(core.CommandStatus.failed, conflict.status);
    try std.testing.expectEqual(core.Reason.driver_rejected, conflict.reason);
    try std.testing.expectEqual(writes_before_conflict, try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));
    const outcome_json = (try dbTextAlloc(rt, alloc, "SELECT outcome_redacted_json FROM commands ORDER BY rowid DESC LIMIT 1;")) orelse return error.TestUnexpectedResult;
    defer alloc.free(outcome_json);
    try std.testing.expect(std.mem.find(u8, outcome_json, "\"conflict_room\":\"Bedroom\"") != null);

    // A timeout after the possible write is uncertain and is never replayed.
    try writeTestText(state_path,
        \\{"version":1,"writes":0,"daikin":{"writes":4,"unit":{"model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","power":false,"mode":"heat","target_tenths":220,"fan":"low","measured_tenths":215,"active":false,"lockout":false,"protect":"none","shum":0,"dt1":"22.0","dt2":"M","dt3":"22.0","dt4":"22.0","dh1":0,"dh2":0,"dh3":0,"dh4":0,"swing":"on","f_rate":0},"group_mode":"heat","members":[{"unit_id":"unit-living","room":"Living room","mode":"off"},{"unit_id":"unit-bed","room":"Bedroom","mode":"off"}],"faults":[{"operation":"set_control","kind":"timeout_after_write"},{"operation":"get_control","kind":"timeout","skip":2}]}}
    );
    const writes_before_timeout = try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" });
    const timeout = try stage4Command(rt, "cmd-daikin-timeout", temp_cap, .{ .integer = 230 });
    try std.testing.expectEqual(core.CommandStatus.unknown, timeout.status);
    try std.testing.expectEqual(writes_before_timeout + 1, try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));
    try std.testing.expectEqual(@as(?i64, 220), temp_cap.state.reported.?.integer);

    // Restart restores the persisted unit configuration and observations.
    try writeTestText(state_path,
        \\{"version":1,"writes":0,"daikin":{"writes":5,"unit":{"model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","power":false,"mode":"heat","target_tenths":230,"fan":"low","measured_tenths":215,"active":false,"lockout":false,"protect":"none","shum":0,"dt1":"22.0","dt2":"M","dt3":"22.0","dt4":"22.0","dh1":0,"dh2":0,"dh3":0,"dh4":0,"swing":"on","f_rate":0},"group_mode":"heat","members":[{"unit_id":"unit-living","room":"Living room","mode":"off"},{"unit_id":"unit-bed","room":"Bedroom","mode":"off"}]}}
    );
    var restarted = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer restarted.deinit();
    const restarted_temp = stage4Capability(restarted, "unit-living", .target_temperature) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?i64, 230), restarted_temp.state.reported.?.integer);
    try std.testing.expectEqual(h.Quality.confirmed, restarted_temp.state.quality);
}

test "simulator accepts Daikin one-click heat combined write" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const state_path = try std.fs.path.join(alloc, &.{ root, "daikin-heat-state.json" });
    defer alloc.free(state_path);
    try writeTestText(state_path, stage4_daikin_runtime_state);

    var sim = try runtime_release.Simulator.open(alloc, std.testing.io, state_path);
    defer sim.deinit(alloc);
    var transport = sim.transport();
    var response: h.TransportResponse = undefined;
    const heat_body =
        "pow=1&mode=heat&stemp=22.0&fan=auto&shum=0&dt1=22.0&dt2=M&dt3=22.0&dt4=22.0&dh1=0&dh2=0&dh3=0&dh4=0&swing=on&f_rate=0&active=0&lockout=0&protect=none";
    try transport.send(.{ .key = "PUT /aircon/set_control_info", .body = heat_body }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("ret=OK", response.body);
    try transport.send(.{ .key = "GET /aircon/get_control_info" }, &response);
    try std.testing.expect(std.mem.find(u8, response.body, "pow=1") != null);
    try std.testing.expect(std.mem.find(u8, response.body, "stemp=22.0") != null);
}

test "runtime rejects Daikin mode changes while group mapping is unverified" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "daikin-state.json" });
    defer alloc.free(state_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);

    try writeTestText(config_path,
        \\[{"integration":"daikin","external_id":"unit-living","endpoint":"192.0.2.20","port":80,"settings":{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true}}]
    );
    try writeTestText(state_path,
        \\{"version":1,"writes":0,"daikin":{"writes":0,"unit":{"model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","power":false,"mode":"heat","target_tenths":220,"fan":"auto","measured_tenths":215,"active":false,"lockout":false,"protect":"none","shum":0,"dt1":"22.0","dt2":"M","dt3":"22.0","dt4":"22.0","dh1":0,"dh2":0,"dh3":0,"dh4":0,"swing":"on","f_rate":0},"group_mode":"heat","members":[{"unit_id":"unit-living","room":"Living room","mode":"off"}]}}
    );
    try writeSimClock(clock_path, 1_000, 1_700_000_000_000);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer rt.deinit();

    const mode_cap = stage4Capability(rt, "unit-living", .climate_mode) orelse return error.TestUnexpectedResult;
    const outcome = try stage4Command(rt, "cmd-daikin-unverified", mode_cap, .{ .symbol = "heat" });
    try std.testing.expectEqual(core.CommandStatus.rejected, outcome.status);
    try std.testing.expectEqual(core.Reason.climate_unverified, outcome.reason);
    try std.testing.expectEqual(@as(i64, 0), try stage4StateInt(alloc, state_path, &.{ "daikin", "writes" }));
}

test "runtime requires explicit consent for cloud-only Daikin and uses cloud endpoints" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);
    try writeSimClock(clock_path, 1_000, 1_700_000_000_000);
    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();

    const denied_db = try std.fs.path.join(alloc, &.{ root, "denied.db" });
    defer alloc.free(denied_db);
    const denied_config = try std.fs.path.join(alloc, &.{ root, "denied-config.json" });
    defer alloc.free(denied_config);
    const denied_state = try std.fs.path.join(alloc, &.{ root, "denied-state.json" });
    defer alloc.free(denied_state);
    try writeTestText(denied_config,
        \\[{"integration":"daikin","external_id":"unit-cloud","endpoint":"onecta-account-1","settings":{"protocol":"onecta_cloud","model":"ONECTA-FTXM25R","firmware":"2.0.0","controller":"ONECTA","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"cloud_consent":false,"group_members":[{"unit_id":"unit-cloud","room":"Living room","outdoor_group":"OUT-1"}]}}]
    );
    try writeTestText(denied_state,
        \\{"version":1,"writes":0,"daikin":{"writes":0,"unit":{"model":"ONECTA-FTXM25R","firmware":"2.0.0","controller":"ONECTA","outdoor_group":"OUT-1","power":false,"mode":"heat","target_tenths":220,"fan":"auto","measured_tenths":215,"active":false,"lockout":false,"protect":"none","shum":0,"dt1":"22.0","dt2":"M","dt3":"22.0","dt4":"22.0","dh1":0,"dh2":0,"dh3":0,"dh4":0,"swing":"on","f_rate":0},"group_mode":"heat","members":[{"unit_id":"unit-cloud","room":"Living room","mode":"off"}]}}
    );
    const denied_options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = denied_db,
        .config_path = denied_config,
        .simulator_enabled = true,
        .simulator_state_path = denied_state,
        .sim_clock_path = clock_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var denied_rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, denied_options);
    defer denied_rt.deinit();
    try std.testing.expect(stage4Capability(denied_rt, "unit-cloud", .target_temperature) == null);

    const allowed_db = try std.fs.path.join(alloc, &.{ root, "allowed.db" });
    defer alloc.free(allowed_db);
    const allowed_config = try std.fs.path.join(alloc, &.{ root, "allowed-config.json" });
    defer alloc.free(allowed_config);
    const allowed_state = try std.fs.path.join(alloc, &.{ root, "allowed-state.json" });
    defer alloc.free(allowed_state);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "homed.secrets" });
    defer alloc.free(secrets_path);
    try writeTestText(secrets_path, "{\"daikin:onecta_token\":\"fixture-onecta-token\"}");
    try writeTestText(allowed_config,
        \\[{"integration":"daikin","external_id":"unit-cloud","endpoint":"onecta-account-1","secret_scope":"daikin","secret_key":"onecta_token","settings":{"protocol":"onecta_cloud","model":"ONECTA-FTXM25R","firmware":"2.0.0","controller":"ONECTA","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"cloud_consent":true,"group_members":[{"unit_id":"unit-cloud","room":"Living room","outdoor_group":"OUT-1"}]}}]
    );
    try writeTestText(allowed_state,
        \\{"version":1,"writes":0,"daikin":{"writes":0,"unit":{"model":"ONECTA-FTXM25R","firmware":"2.0.0","controller":"ONECTA","outdoor_group":"OUT-1","power":false,"mode":"heat","target_tenths":220,"fan":"auto","measured_tenths":215,"active":false,"lockout":false,"protect":"none","shum":0,"dt1":"22.0","dt2":"M","dt3":"22.0","dt4":"22.0","dh1":0,"dh2":0,"dh3":0,"dh4":0,"swing":"on","f_rate":0},"group_mode":"heat","members":[{"unit_id":"unit-cloud","room":"Living room","mode":"off"}]}}
    );
    const allowed_options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = allowed_db,
        .config_path = allowed_config,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = allowed_state,
        .sim_clock_path = clock_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var allowed_rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, allowed_options);
    defer allowed_rt.deinit();
    const temp_cap = stage4Capability(allowed_rt, "unit-cloud", .target_temperature) orelse return error.TestUnexpectedResult;
    const outcome = try stage4Command(allowed_rt, "cmd-daikin-cloud", temp_cap, .{ .integer = 220 });
    try std.testing.expectEqual(core.CommandStatus.confirmed, outcome.status);
    try std.testing.expectEqual(@as(i64, 1), try stage4StateInt(alloc, allowed_state, &.{ "daikin", "writes" }));
}

test "runtime initializes remote replication with filtered projection and disabled remote control" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "homed.secrets" });
    defer alloc.free(secrets_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-state.json" });
    defer alloc.free(state_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);

    try writeStage3Config(config_path);
    try writeTestText(secrets_path, "{\"hue:clip_v2\":\"stage5-fixture-credential\"}");
    try writeStage3SimState(alloc, state_path, false, false, true, 10);
    try writeSimClock(clock_path, 1_000, stage3_utc_base);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .refresh_interval_ms = 600_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer rt.deinit();

    const board = rt.replication orelse return error.TestUnexpectedResult;
    try std.testing.expect(board.epoch().len > 0);
    try std.testing.expect(std.mem.startsWith(u8, board.epoch(), "boot-"));
    try std.testing.expect(!board.isConnected());
    try std.testing.expect(!rt.engine.policy.remote_enabled);
    try std.testing.expect(!rt.engine.policy.remote_kill_switch);

    const filter = board.projectionFilter();
    try std.testing.expect(filter.allowsChannel(.lighting));
    try std.testing.expect(filter.allowsChannel(.climate));
    try std.testing.expect(filter.allowsChannel(.sensors));
    try std.testing.expect(!filter.allowsChannel(.credentials));
    try std.testing.expect(!filter.allowsChannel(.raw_inventory));
    try std.testing.expect(!filter.allowsChannel(.sql));

    try std.testing.expectError(error.InvalidConfig, board.issueChallenge("owner", "cred", &.{"t"}));
}

fn historyGreeting(home: *TestHome, board: *replication.BoardReplication) !replication.HelloBody {
    _ = try board.connect("history-fixture");
    const bytes = board.takeOutbound() orelse return error.NoOutboundFrame;
    defer std.testing.allocator.free(bytes);
    const alloc = home.arena.allocator();
    const frame = try replication.decodeOutboundFrame(alloc, try alloc.dupe(u8, bytes));
    return frame.body.hello;
}

test "dashboard history identity survives an ordinary boot but not export changes or a different home" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const first = blk: {
        const rt = try home.start();
        defer rt.deinit();
        break :blk try historyGreeting(&home, rt.replication.?);
    };
    const reapproved = blk: {
        const rt = try home.start();
        defer rt.deinit();
        const board = rt.replication.?;
        const restarted = try historyGreeting(&home, board);
        try std.testing.expect(!std.mem.eql(u8, first.epoch, restarted.epoch));
        try std.testing.expectEqualStrings(first.instance_id, restarted.instance_id);
        try board.setChannel(.sensors, true);
        const unchanged = try historyGreeting(&home, board);
        try std.testing.expectEqualStrings(first.instance_id, unchanged.instance_id);
        try board.setChannel(.sensors, false);
        const restricted = try historyGreeting(&home, board);
        try std.testing.expect(!std.mem.eql(u8, first.instance_id, restricted.instance_id));
        try board.setChannel(.sensors, true);
        const restored = try historyGreeting(&home, board);
        try std.testing.expect(!std.mem.eql(u8, restricted.instance_id, restored.instance_id));
        try std.testing.expect(!std.mem.eql(u8, first.instance_id, restored.instance_id));
        break :blk restored;
    };
    {
        const rt = try home.start();
        defer rt.deinit();
        const next = try historyGreeting(&home, rt.replication.?);
        try std.testing.expectEqualStrings(reapproved.instance_id, next.instance_id);
        const prefix = "home-projection-v1-";
        try std.testing.expect(std.mem.startsWith(u8, next.instance_id, prefix));
        try std.testing.expect(runtime.decodePublicId(next.instance_id[prefix.len..]) != null);
    }
    var other = TestHome.init();
    defer other.deinit();
    try other.prepare();
    const rt = try other.start();
    defer rt.deinit();
    const different = try historyGreeting(&other, rt.replication.?);
    try std.testing.expect(!std.mem.eql(u8, first.instance_id, different.instance_id));
}

fn historyBoot(home: *TestHome) !replication.HelloBody {
    const rt = try home.start();
    defer rt.deinit();
    return historyGreeting(home, rt.replication.?);
}

fn enableHistoryRemotePower(home: *TestHome, rt: *runtime.Runtime, id: h.PublicId) !ipc.Body {
    const target = std.fmt.bytesToHex(id.bytes, .lower);
    return home.admin(rt, .remote, .{
        .action = "set_targets",
        .enabled = true,
        .targets = .{.{ .target = target[0..], .allowed_values = .{true} }},
    });
}

test "dashboard history keeps the live filter, epoch and identity when a channel change cannot commit" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    const board = rt.replication.?;
    const first = try historyGreeting(&home, board);
    const filter = board.projectionFilter().*;

    rt.storage.?.setInjectedFailure(.disk_full);
    defer rt.storage.?.setInjectedFailure(.none);
    try std.testing.expectError(error.ProjectionUnavailable, board.setChannel(.sensors, false));
    try std.testing.expectEqualDeep(filter, board.projectionFilter().*);
    try std.testing.expectEqualStrings(first.epoch, board.epoch());
    try std.testing.expect(board.isConnected());
    const unchanged = try historyGreeting(&home, board);
    try std.testing.expectEqualStrings(first.instance_id, unchanged.instance_id);
}

test "dashboard history kill blocks remote writes until a failed rotation is retried before release" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rotated = blk: {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const board = rt.replication.?;
        const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
        try std.testing.expect((try enableHistoryRemotePower(&home, rt, power.id)).remote == .ok);
        try std.testing.expect(rt.engine.policy.remote_enabled);
        const first = try historyGreeting(&home, board);

        rt.storage.?.setInjectedFailure(.disk_full);
        defer rt.storage.?.setInjectedFailure(.none);
        try std.testing.expectError(error.ProjectionUnavailable, board.remoteKillSwitch());
        try std.testing.expect(!board.isConnected() and board.connector_stopped);
        try std.testing.expectError(error.ConnectorStopped, board.connect("history-fixture"));
        try std.testing.expectError(error.ProjectionUnavailable, board.restartConnector());
        const release = .{ .action = "kill_switch", .engage = false };
        try std.testing.expect((try home.admin(rt, .remote, release)) == .@"error");
        try std.testing.expect(rt.engine.policy.remote_kill_switch and !rt.engine.policy.remote_enabled);
        try std.testing.expectError(error.ConnectorStopped, board.connect("history-fixture"));
        const denied = try enableHistoryRemotePower(&home, rt, power.id);
        try std.testing.expectEqualStrings("forbidden", denied.@"error".code);

        rt.storage.?.setInjectedFailure(.none);
        try std.testing.expect((try home.admin(rt, .remote, release)).remote == .ok);
        try std.testing.expect(!rt.engine.policy.remote_kill_switch and !rt.engine.policy.remote_enabled);
        // Release must commit the new identity, not defer the retry to connect.
        rt.storage.?.setInjectedFailure(.disk_full);
        const next = try historyGreeting(&home, board);
        try std.testing.expect(!std.mem.eql(u8, first.instance_id, next.instance_id));
        break :blk next;
    };
    const restarted = try historyBoot(&home);
    try std.testing.expectEqualStrings(rotated.instance_id, restarted.instance_id);
}

test "dashboard history rotates independently for a changed remote origin or RP binding on boot" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.remote_origin = "https://dashboard.home.test";
    home.options.remote_rp_id = "home.test";
    const first = try historyBoot(&home);
    home.options.remote_origin = "https://view.home.test";
    const origin = try historyBoot(&home);
    try std.testing.expect(!std.mem.eql(u8, first.instance_id, origin.instance_id));
    home.options.remote_rp_id = "view.home.test";
    const rp = try historyBoot(&home);
    try std.testing.expect(!std.mem.eql(u8, origin.instance_id, rp.instance_id));
    const unchanged = try historyBoot(&home);
    try std.testing.expectEqualStrings(rp.instance_id, unchanged.instance_id);
}

test "dashboard history disables remote but preserves local commands when boot cannot persist a new policy" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.remote_origin = "https://dashboard.home.test";
    home.options.remote_rp_id = "home.test";
    const first = try historyBoot(&home);
    const path = try home.arena.allocator().dupeSentinel(u8, home.options.db_path, 0);
    var db = try st.sqlite.Db.open(path, st.sqlite.SQLITE_OPEN_READWRITE, 100);
    defer db.close();
    try db.exec(
        \\CREATE TRIGGER reject_policy BEFORE UPDATE ON projection_identity
        \\WHEN OLD.policy <> NEW.policy BEGIN
        \\  SELECT RAISE(ABORT, 'projection storage unavailable');
        \\END;
    );
    home.options.remote_origin = "https://view.home.test";
    {
        const rt = try home.start();
        defer rt.deinit();
        try std.testing.expect(rt.replication == null);
        try rt.startServer();
        const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
        const denied = try enableHistoryRemotePower(&home, rt, power.id);
        try std.testing.expectEqualStrings("unavailable", denied.@"error".code);
        try std.testing.expect(!rt.engine.policy.remote_enabled);
        const local = try stage4Command(rt, "local-without-projection", power, .{ .boolean = true });
        try std.testing.expectEqual(core.CommandStatus.confirmed, local.status);
        try std.testing.expect(try simLampOn(std.testing.allocator, home.options.simulator_state_path.?));
    }
    try db.exec("DROP TRIGGER reject_policy;");
    const recovered = try historyBoot(&home);
    try std.testing.expect(!std.mem.eql(u8, first.instance_id, recovered.instance_id));
}

test "stage 6 runtime seals archive and exports opt-in dataset projection" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "homed.secrets" });
    defer alloc.free(secrets_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-state.json" });
    defer alloc.free(state_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);
    const rules_path = try std.fs.path.join(alloc, &.{ root, "rules.json" });
    defer alloc.free(rules_path);
    const spool_dir = try std.fs.path.join(alloc, &.{ root, "spool" });
    defer alloc.free(spool_dir);
    const projection_dir = try std.fs.path.join(alloc, &.{ root, "projection" });
    defer alloc.free(projection_dir);

    try writeStage3Config(config_path);
    try writeTestText(secrets_path, "{\"hue:clip_v2\":\"stage6-fixture-credential\"}");
    try writeStage3SimState(alloc, state_path, false, false, true, 10);
    try writeStage3Rules(rules_path);
    try writeSimClock(clock_path, 1_000, stage3_utc_base);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .rules_path = rules_path,
        .refresh_interval_ms = 1_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
        .archive_spool_dir = spool_dir,
        .archive_projection_dir = projection_dir,
        .archive_dataset_repo = "owner/home-semantic",
        .archive_dataset_config_name = "semantic-v1",
        .archive_dataset_stream = "semantic_events",
        .archive_sim_dataset_eligible = true,
        .archive_seal_interval_ms = 200,
    };
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    defer rt.deinit();

    // Drive the hallway rule so a rule decision is stored.
    try writeStage3SimState(alloc, state_path, false, true, true, 10);
    try writeSimClock(clock_path, 6_000, stage3_utc_base + 5_000);
    try rt.stepOnce();
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM events WHERE kind = 'rule_decision';"));

    // Advance past the UTC day boundary so the completed day seals.
    try writeSimClock(clock_path, 7_000, stage3_utc_base + 86_400_000 + 2_000);
    try rt.stepOnce();

    // The sealed part is recorded in the SQLite outbox.
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM archive_jobs WHERE stream = 'semantic_events' AND status = 'sealed';"));

    // The opt-in projection exported approved rows from the local spool.
    const proj_path = try std.fmt.allocPrint(alloc, "{s}/dataset_semantic_events_schema_v1.jsonl", .{projection_dir});
    defer alloc.free(proj_path);
    const proj = std.Io.Dir.cwd().readFileAlloc(std.testing.io, proj_path, alloc, .limited(1 << 20)) catch
        return error.TestUnexpectedResult;
    defer alloc.free(proj);
    try std.testing.expect(std.mem.find(u8, proj, "\"schema_version\"") != null);
    try std.testing.expect(std.mem.find(u8, proj, "\"rule_decision\"") != null);
}

test "stage 6 AI explain resolves a saved decision offline and fails cleanly when unavailable" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const db_path = try std.fs.path.join(alloc, &.{ root, "homed.db" });
    defer alloc.free(db_path);
    const config_path = try std.fs.path.join(alloc, &.{ root, "config.json" });
    defer alloc.free(config_path);
    const secrets_path = try std.fs.path.join(alloc, &.{ root, "homed.secrets" });
    defer alloc.free(secrets_path);
    const state_path = try std.fs.path.join(alloc, &.{ root, "hue-state.json" });
    defer alloc.free(state_path);
    const clock_path = try std.fs.path.join(alloc, &.{ root, "sim-clock.json" });
    defer alloc.free(clock_path);
    const rules_path = try std.fs.path.join(alloc, &.{ root, "rules.json" });
    defer alloc.free(rules_path);

    try writeStage3Config(config_path);
    try writeTestText(secrets_path, "{\"hue:clip_v2\":\"stage6-fixture-credential\"}");
    try writeStage3SimState(alloc, state_path, false, false, true, 10);
    try writeStage3Rules(rules_path);
    try writeSimClock(clock_path, 1_000, stage3_utc_base);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    const options: runtime_release.Options = .{
        .socket_dir = root,
        .db_path = db_path,
        .config_path = config_path,
        .secret_store_path = secrets_path,
        .simulator_enabled = true,
        .simulator_state_path = state_path,
        .sim_clock_path = clock_path,
        .rules_path = rules_path,
        .refresh_interval_ms = 1_000,
        .reconcile_interval_ms = 600_000,
        .history_summary_interval_ms = 0,
        .history_purge_interval_ms = 0,
    };
    var rt = try runtime_release.Runtime.init(alloc, std.testing.io, &env, options);
    var rt_alive = true;
    defer if (rt_alive) rt.deinit();

    // Store a hallway rule decision.
    try writeStage3SimState(alloc, state_path, false, true, true, 10);
    try writeSimClock(clock_path, 6_000, stage3_utc_base + 5_000);
    try rt.stepOnce();
    const event_text = (try dbTextAlloc(rt, alloc, "SELECT id FROM events WHERE kind = 'rule_decision' ORDER BY id LIMIT 1;")) orelse return error.TestUnexpectedResult;
    defer alloc.free(event_text);
    const event_id = try std.fmt.parseInt(u64, event_text, 10);
    rt.deinit();
    rt_alive = false;

    const io = std.testing.io;
    // Offline simulated explanation of the stored decision.
    const fake_opts = runtime_release.runtime_ai.CliOptions{
        .db_path = db_path,
        .sim_fake = true,
    };
    const explained = try runtime_release.runtime_ai.explainCli(alloc, io, fake_opts, .{ .event_id = event_id });
    defer alloc.free(explained);
    try std.testing.expect(std.mem.find(u8, explained, "\"simulated\":true") != null);
    try std.testing.expect(std.mem.find(u8, explained, "\"native_npu_accepted\":false") != null);
    try std.testing.expect(std.mem.find(u8, explained, "VENTUNO Q") != null);

    // An unreachable model returns a typed error without crashing or blocking.
    const dead_opts = runtime_release.runtime_ai.CliOptions{
        .db_path = db_path,
        .endpoint = "127.0.0.1:1",
    };
    const dead = runtime_release.runtime_ai.explainCli(alloc, io, dead_opts, .{ .event_id = event_id }) catch null;
    try std.testing.expect(dead == null);
    if (dead) |text| alloc.free(text);
}

const TestHome = struct {
    tmp: std.testing.TmpDir,
    arena: std.heap.ArenaAllocator,
    env: std.process.Environ.Map,
    bluez: ble_fx.FakeBlueZ,
    options: runtime.Options = .{},

    fn init() TestHome {
        return .{
            .tmp = std.testing.tmpDir(.{ .iterate = true }),
            .arena = std.heap.ArenaAllocator.init(std.testing.allocator),
            .env = std.process.Environ.Map.init(std.testing.allocator),
            .bluez = ble_fx.FakeBlueZ.init(std.testing.allocator),
        };
    }

    fn deinit(self: *TestHome) void {
        self.bluez.deinit();
        self.env.deinit();
        self.arena.deinit();
        self.tmp.cleanup();
    }

    fn prepare(self: *TestHome) !void {
        const alloc = self.arena.allocator();
        const root = try tmpAbsolutePath(&self.tmp, alloc);
        self.options = .{
            .socket_dir = root,
            .db_path = try std.fs.path.join(alloc, &.{ root, "home.db" }),
            .config_path = try std.fs.path.join(alloc, &.{ root, "config.json" }),
            .secret_store_path = try std.fs.path.join(alloc, &.{ root, "credentials" }),
            .simulator_enabled = true,
            .simulator_state_path = try std.fs.path.join(alloc, &.{ root, "state.json" }),
            .sim_clock_path = try std.fs.path.join(alloc, &.{ root, "clock.json" }),
            .ble_bus = self.bluez.asBus(),
            .ble_adapters = &.{"hci0"},
            .refresh_interval_ms = 600_000,
            .reconcile_interval_ms = 600_000,
            .history_summary_interval_ms = 0,
            .history_purge_interval_ms = 0,
        };
        try writeStage3Config(self.options.config_path.?);
        try writeStage3SimState(alloc, self.options.simulator_state_path.?, false, false, true, 10);
        try writeTestText(self.options.secret_store_path.?, "{\"hue:clip_v2\":\"retained-fixture-secret\"}");
        try writeSimClock(self.options.sim_clock_path.?, 1_000, stage3_utc_base);
    }

    fn start(self: *TestHome) !*runtime.Runtime {
        return runtime.Runtime.init(std.testing.allocator, std.testing.io, &self.env, self.options);
    }

    fn tick(self: *TestHome, rt: *runtime.Runtime, elapsed_ms: u64) !void {
        try writeSimClock(self.options.sim_clock_path.?, 1_000 + elapsed_ms, stage3_utc_base + elapsed_ms);
        try rt.stepOnce();
    }

    fn exchange(self: *TestHome, rt: *runtime.Runtime, request: []const u8) !ipc.ValidatedEnvelope {
        const alloc = self.arena.allocator();
        const path = try std.fs.path.join(alloc, &.{ self.options.socket_dir, "local.sock" });
        return ipc.exchangeForTest(alloc, rt.server.?, path, request);
    }

    fn admin(self: *TestHome, rt: *runtime.Runtime, kind: ipc.EnvelopeKind, body: anytype) !ipc.Body {
        const request = try std.json.Stringify.valueAlloc(self.arena.allocator(), .{
            .v = 1,
            .kind = @tagName(kind),
            .request_id = "owner",
            .body = body,
        }, .{});
        return (try self.exchange(rt, request)).body;
    }

    fn history(self: *TestHome, rt: *runtime.Runtime, target: []const u8, resolution: []const u8, cursor: ?[]const u8, limit: u32) !ipc.Body {
        return self.admin(rt, .history, .{
            .action = "query",
            .target = target,
            .start_utc_ms = 1,
            .end_utc_ms = 200_000,
            .resolution = resolution,
            .cursor = cursor,
            .limit = limit,
        });
    }

    fn snapshot(self: *TestHome, rt: *runtime.Runtime) !ipc.SnapshotPart {
        const reply = try self.exchange(rt,
            \\{"v":1,"kind":"snapshot","request_id":"snapshot","body":{"snapshot_id":"initial","part":1,"final":true,"epoch":"initial","revision":"0","areas":[],"devices":[],"descriptors":[],"observations":[]}}
        );
        try std.testing.expect(reply.trace_context != null);
        return reply.body.snapshot;
    }

    fn endpoint(self: *TestHome, rt: *runtime.Runtime) ![]const u8 {
        const alloc = self.arena.allocator();
        const json = (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration = 'hue';")).?;
        const spec = try std.json.parseFromSliceLeaky(std.json.Value, alloc, json, .{});
        return spec.object.get("endpoint").?.string;
    }
};

// An independent peer: read and check the actual wire bytes, not a decoded
// TransportRequest passed back through the client under test.
const DeviceTransportServer = struct {
    const linux = std.os.linux;
    const Exchange = struct {
        request: ?[]const u8 = null,
        reply: []const u8 = "",
        frame_len: ?u32 = null,
        expected_error: ?h.DriverError = null,
    };

    listener: std.Io.net.Server,
    script: []const Exchange,
    thread: ?std.Thread = null,
    failure: ?anyerror = null,

    fn path(home: *TestHome) ![]const u8 {
        const alloc = home.arena.allocator();
        return std.fs.path.join(alloc, &.{ try tmpAbsolutePath(&home.tmp, alloc), "transport.sock" });
    }

    fn start(self: *DeviceTransportServer, socket: []const u8, script: []const Exchange) !void {
        const address = try std.Io.net.UnixAddress.init(socket);
        self.* = .{ .listener = try address.listen(std.testing.io, .{}), .script = script };
        errdefer self.listener.deinit(std.testing.io);
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn finish(self: *DeviceTransportServer) !void {
        if (self.thread) |thread| thread.join();
        self.thread = null;
        if (self.failure) |err| return err;
    }

    fn deinit(self: *DeviceTransportServer) void {
        if (self.thread) |thread| thread.join();
        self.listener.deinit(std.testing.io);
    }

    fn run(self: *DeviceTransportServer) void {
        for (self.script) |exchange| {
            self.serve(exchange) catch |err| {
                self.failure = err;
                return;
            };
        }
    }

    fn serve(self: *DeviceTransportServer, exchange: Exchange) !void {
        const listener = self.listener.socket.handle;
        var fds = [_]linux.pollfd{.{ .fd = listener, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&fds, 1, 2000) != 1) return error.MissingTransportRequest;
        const rc = linux.accept4(listener, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return error.AcceptFailed;
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);

        var prefix: [4]u8 = undefined;
        try readAll(fd, &prefix);
        const len = std.mem.readInt(u32, &prefix, .big);
        var frame: [128 * 1024]u8 = undefined;
        if (len == 0 or len > frame.len) return error.BadRequestLength;
        try readAll(fd, frame[0..len]);
        if (exchange.request) |expected| {
            if (!std.mem.eql(u8, expected, frame[0..len])) return error.UnexpectedTransportRequest;
        }
        std.mem.writeInt(u32, &prefix, exchange.frame_len orelse @intCast(exchange.reply.len), .big);
        try writeAll(fd, prefix[0..1]);
        try writeAll(fd, prefix[1..]);
        try writeAll(fd, exchange.reply);
    }

    fn readAll(fd: linux.fd_t, buf: []u8) !void {
        var n: usize = 0;
        while (n < buf.len) {
            const rc = linux.read(fd, buf[n..].ptr, buf.len - n);
            if (linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS or rc == 0) return error.ReadFailed;
            n += rc;
        }
    }

    fn writeAll(fd: linux.fd_t, buf: []const u8) !void {
        var n: usize = 0;
        while (n < buf.len) {
            const rc = linux.sendto(fd, buf[n..].ptr, buf.len - n, linux.MSG.NOSIGNAL, null, 0);
            if (linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS or rc == 0) return error.WriteFailed;
            n += rc;
        }
    }
};

test "device transport v1 frames a bound request, owns the decoded response and correlates the next connection" {
    var home = TestHome.init();
    defer home.deinit();
    const socket = try DeviceTransportServer.path(&home);
    var server: DeviceTransportServer = undefined;
    try server.start(socket, &.{
        .{
            .request =
            \\{"version":1,"request_id":1,"method":"PUT","path":"/clip/v2/resource/light/11?x=1","endpoint":"fe80::a%eth0","port":443,"headers":[{"name":"hue-application-key","value":"fixture"},{"name":"Accept","value":"application/json"}],"body":"{\"on\":true}","timeout_ms":1234,"tls":true,"tls_external_id":"001788fffe123456"}
            ,
            .reply =
            \\{"version":1,"request_id":1,"ok":true,"status":202,"body":"{\"accepted\":true}","verified_peer_id":"001788fffe123456"}
            ,
        },
        .{
            .request =
            \\{"version":1,"request_id":2,"method":"POST","path":"/state","endpoint":"192.168.1.20","port":80,"headers":[],"body":"{\"accepted\":true}","timeout_ms":3000,"tls":false}
            ,
            .reply =
            \\{"version":1,"request_id":2,"ok":true,"status":404,"body":"not found"}
            ,
        },
    });
    defer server.deinit();
    var client = try runtime.TransportClient.init(std.testing.allocator, socket);
    defer client.deinit();
    const transport = client.transport();
    var reply: h.TransportResponse = undefined;
    var bridge = "001788fffe123456".*;
    try transport.send(.{
        .key = "PUT /clip/v2/resource/light/11?x=1",
        .body = "{\"on\":true}",
        .timeout_ms = 1234,
        .headers = &.{ .{ .name = "hue-application-key", .value = "fixture" }, .{ .name = "Accept", .value = "application/json" } },
        .tls_peer = .{ .endpoint = "fe80::a%eth0", .port = 443, .external_id = &bridge },
    }, &reply);
    @memset(&bridge, '0');
    try std.testing.expectEqual(@as(u16, 202), reply.status);
    try std.testing.expectEqualStrings("001788fffe123456", reply.verified_peer_id.?);
    try std.testing.expectEqualStrings("{\"accepted\":true}", reply.body);
    // The borrowed body must remain readable while serializing the next send.
    try transport.send(.{
        .key = "POST /state",
        .body = reply.body,
        .http_peer = .{ .endpoint = "192.168.1.20", .port = 80 },
    }, &reply);
    try server.finish();
    try std.testing.expectEqual(@as(u16, 404), reply.status);
    try std.testing.expectEqualStrings("not found", reply.body);
    try std.testing.expect(reply.verified_peer_id == null);
}

test "device transport rejects malformed, mismatched and oversized replies and maps service errors" {
    var home = TestHome.init();
    defer home.deinit();
    const socket = try DeviceTransportServer.path(&home);
    const prefix = "{\"version\":1,\"request_id\":1,\"ok\":true,\"status\":200,\"body\":\"";
    const oversized = try home.arena.allocator().alloc(u8, prefix.len + 4 * 1024 * 1024 + 1 + 2);
    @memcpy(oversized[0..prefix.len], prefix);
    @memset(oversized[prefix.len .. oversized.len - 2], 'x');
    @memcpy(oversized[oversized.len - 2 ..], "\"}");
    const failure = "{\"version\":1,\"request_id\":1,\"ok\":false,\"status\":0,\"body\":\"\",\"error\":";
    const script = [_]DeviceTransportServer.Exchange{
        .{ .reply = failure ++ "\"unauthorized\"}", .expected_error = error.Unauthorized },
        .{ .reply = failure ++ "\"timeout\"}", .expected_error = error.Timeout },
        .{ .reply = failure ++ "\"transport\"}", .expected_error = error.Transport },
        .{ .reply = failure ++ "\"invalid_config\"}", .expected_error = error.InvalidConfig },
        .{ .reply = failure ++ "\"invalid_response\"}", .expected_error = error.InvalidResponse },
        .{ .reply = failure ++ "\"other\"}", .expected_error = error.Transport },
        .{ .frame_len = 0 },
        .{ .frame_len = 24 * 1024 * 1024 + 1025 },
        .{ .frame_len = 10, .reply = "{}" },
        .{ .reply = "not json" },
        .{ .reply = "{\"version\":2,\"request_id\":1,\"ok\":true,\"status\":200,\"body\":\"\"}" },
        .{ .reply = "{\"version\":1,\"request_id\":2,\"ok\":true,\"status\":200,\"body\":\"\"}" },
        .{ .reply = "{\"version\":1,\"request_id\":\"1\",\"ok\":true,\"status\":200,\"body\":\"\"}" },
        .{ .reply = "{\"version\":1,\"request_id\":1,\"ok\":true,\"status\":199,\"body\":\"\"}" },
        .{ .reply = "{\"version\":1,\"request_id\":1,\"ok\":true,\"status\":600,\"body\":\"\"}" },
        .{ .reply = "{\"version\":1,\"request_id\":1,\"ok\":false,\"status\":0,\"body\":\"\"}" },
        .{ .reply = prefix ++ "\",\"status\":200}" },
        .{ .reply = prefix ++ "\",\"error\":\"timeout\"}" },
        .{ .reply = prefix ++ "\"}", .expected_error = error.Unauthorized },
        .{ .reply = prefix ++ "\",\"verified_peer_id\":\"other\"}", .expected_error = error.Unauthorized },
        .{ .reply = oversized },
    };
    var server: DeviceTransportServer = undefined;
    try server.start(socket, &script);
    defer server.deinit();
    for (script) |exchange| {
        var client = try runtime.TransportClient.init(std.testing.allocator, socket);
        defer client.deinit();
        var reply: h.TransportResponse = undefined;
        try std.testing.expectError(exchange.expected_error orelse error.InvalidResponse, client.transport().send(.{
            .key = "GET /api/gateway",
            .tls_peer = .{ .endpoint = "gateway.local", .port = 8443, .external_id = "gateway" },
        }, &reply));
    }
    try server.finish();
}

test "device transport fails before connecting on unbound, injected and over-budget requests and times out on a silent peer" {
    const linux = std.os.linux;
    var home = TestHome.init();
    defer home.deinit();
    const socket = try DeviceTransportServer.path(&home);
    const addr = try std.Io.net.UnixAddress.init(socket);
    var listener = try addr.listen(std.testing.io, .{});
    defer listener.deinit(std.testing.io);
    for ([_][]const u8{ "", "relative", "/tmp/bad\x00path" }) |bad| {
        try std.testing.expectError(error.InvalidConfig, runtime.TransportClient.init(std.testing.allocator, bad));
    }
    var client = try runtime.TransportClient.init(std.testing.allocator, socket);
    defer client.deinit();
    const transport = client.transport();
    var reply: h.TransportResponse = undefined;
    const peer = h.TransportRequest.HttpPeer{ .endpoint = "192.168.1.20", .port = 80 };
    const too_many: [33]h.TransportRequest.Header = @splat(.{ .name = "Accept", .value = "*" });
    const expanded = try home.arena.allocator().alloc(u8, 64 * 1024);
    @memset(expanded, '"');
    for ([_]h.TransportRequest{
        .{ .key = "GET /onecta/v1/model_info" },
        .{ .key = "GET /", .http_peer = peer, .tls_peer = .{ .endpoint = "other", .port = 443, .external_id = "id" } },
        .{ .key = "GET /", .http_peer = .{ .endpoint = "host\r\nextra", .port = 80 } },
        .{ .key = "GET /", .http_peer = .{ .endpoint = "host", .port = 443 } },
        .{ .key = "GET /", .tls_peer = .{ .endpoint = "host", .port = 443, .external_id = "a\nb" } },
        .{ .key = "GET http://host/", .http_peer = peer },
        .{ .key = "GET //host", .http_peer = peer },
        .{ .key = "GET /\r\nextra", .http_peer = peer },
        .{ .key = "PATCH /a b", .http_peer = peer },
        .{ .key = "CONNECT /", .http_peer = peer },
        .{ .key = "GET /", .http_peer = peer, .timeout_ms = 0 },
        .{ .key = "GET /", .http_peer = peer, .timeout_ms = 60_001 },
        .{ .key = "GET /", .http_peer = peer, .headers = &too_many },
        .{ .key = "GET /", .http_peer = peer, .headers = &.{.{ .name = "Accept", .value = "*\r\nExtra: x" }} },
        .{ .key = "POST /", .http_peer = peer, .body = "a\x00b" },
        .{ .key = "POST /", .http_peer = peer, .body = expanded },
    }) |request| try std.testing.expectError(error.InvalidConfig, transport.send(request, &reply));
    var fds = [_]linux.pollfd{.{ .fd = listener.socket.handle, .events = linux.POLL.IN, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 0), linux.poll(&fds, 1, 0));
    try std.testing.expectError(error.Timeout, transport.send(.{ .key = "GET /", .http_peer = peer, .timeout_ms = 10 }, &reply));
}

test "simulator takes precedence and an unavailable production socket fails startup with configured network drivers" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.transport_socket = try DeviceTransportServer.path(&home);
    {
        const rt = try home.start();
        defer rt.deinit();
        const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power) orelse return error.TestUnexpectedResult;
        try std.testing.expect(power.state.quality == .confirmed and !power.state.reported.?.boolean);
    }
    home.options.simulator_enabled = false;
    home.options.simulator_state_path = null;
    try std.testing.expectError(error.TransportUnavailable, home.start());
}

test "production runtime uses HOME_TRANSPORT_SOCKET for bound plain Daikin requests and rejects cloud account routing" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.simulator_enabled = false;
    home.options.simulator_state_path = null;
    const socket = try DeviceTransportServer.path(&home);
    try home.env.put("HOME_TRANSPORT_SOCKET", socket);
    const config = try stage4DaikinConfig("unit-living", "[]");
    defer std.testing.allocator.free(config);
    try writeTestText(home.options.config_path.?, config);
    var server: DeviceTransportServer = undefined;
    try server.start(socket, &.{
        .{
            .request =
            \\{"version":1,"request_id":1,"method":"GET","path":"/aircon/get_model_info","endpoint":"192.0.2.20","port":80,"headers":[],"body":"","timeout_ms":3000,"tls":false}
            ,
            .reply =
            \\{"version":1,"request_id":1,"ok":true,"status":200,"body":"ret=OK,model=FTXM25R,sw=1.2.3,controller=BRP069B41,outdoor_group=OUT-1"}
            ,
        },
        .{ .reply =
        \\{"version":1,"request_id":2,"ok":true,"status":200,"body":"ret=OK,model=FTXM25R,sw=1.2.3,controller=BRP069B41,outdoor_group=OUT-1"}
        },
        .{ .reply =
        \\{"version":1,"request_id":3,"ok":true,"status":200,"body":"ret=OK,pow=0,mode=heat,stemp=25.0,fan=low,active=0"}
        },
        .{ .reply =
        \\{"version":1,"request_id":4,"ok":true,"status":200,"body":"ret=OK,htemp=21.5,otemp=12.0"}
        },
    });
    defer server.deinit();
    const rt = try home.start();
    defer rt.deinit();
    try server.finish();
    try expectDaikinReadback(rt);
    try rt.startServer();
    const form = try startManualDaikin(&home, rt);
    const denied = try submitDaikinForm(&home, rt, form, .{
        .device_id = "unit-cloud",
        .protocol = "onecta_cloud",
        .cloud_account = "onecta-account-1",
        .model = "FTXM25R",
        .firmware = "1.2.3",
        .controller = "BRP069B41",
        .outdoor_group = "OUT-1",
        .room = "Living room",
        .enabled = true,
        .min_temperature = "160",
        .max_temperature = "240",
        .onecta_token = "fixture-onecta-token",
        .cloud_consent = true,
    });
    try std.testing.expectEqualStrings("ONECTA cloud transport is unavailable.", denied.recoverable_failure.message);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances WHERE external_id='unit-cloud';"));
    try std.testing.expect(std.mem.find(u8, try readTestText(home.arena.allocator(), home.options.secret_store_path.?), "fixture-onecta-token") == null);
}

test "production setup binds a lowercase Hue certificate identity and verifies Somfy before disclosing its token" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.simulator_enabled = false;
    home.options.simulator_state_path = null;
    home.options.transport_socket = try DeviceTransportServer.path(&home);
    try home.env.put("HOME_TRANSPORT_SOCKET", "/invalid/ignored");
    try writeTestText(home.options.config_path.?, "[]");
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    var server: DeviceTransportServer = undefined;
    try server.start(home.options.transport_socket.?, &.{
        .{
            .request =
            \\{"version":1,"request_id":1,"method":"POST","path":"/api","endpoint":"192.168.1.10","port":443,"headers":[],"body":"{\"devicetype\":\"home#homed\"}","timeout_ms":3000,"tls":true,"tls_external_id":"001788fffe123456"}
            ,
            .reply =
            \\{"version":1,"request_id":1,"ok":true,"status":200,"body":"[{\"success\":{\"username\":\"new-fixture-key\"}}]","verified_peer_id":"001788fffe123456"}
            ,
        },
        .{
            .request =
            \\{"version":1,"request_id":2,"method":"GET","path":"/clip/v2/resource","endpoint":"192.168.1.10","port":443,"headers":[{"name":"hue-application-key","value":"new-fixture-key"}],"body":"","timeout_ms":3000,"tls":true,"tls_external_id":"001788fffe123456"}
            ,
            .reply =
            \\{"version":1,"request_id":2,"ok":true,"status":200,"body":"{\"data\":[],\"errors\":[]}","verified_peer_id":"001788fffe123456"}
            ,
        },
        .{ .reply =
        \\{"version":1,"request_id":3,"ok":true,"status":200,"body":"{\"data\":[],\"errors\":[]}","verified_peer_id":"001788fffe123456"}
        },
        .{
            .request =
            \\{"version":1,"request_id":4,"method":"GET","path":"/api/gateway","endpoint":"192.168.1.20","port":8443,"headers":[],"body":"","timeout_ms":3000,"tls":true,"tls_external_id":"tahoma-fixture-001"}
            ,
            .reply =
            \\{"version":1,"request_id":4,"ok":true,"status":401,"body":"","verified_peer_id":"tahoma-fixture-999"}
            ,
        },
    });
    defer server.deinit();
    _ = try rt.discovery_engine.onAdvertisement(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_hue._tcp.local.",
        .instance_name = "Hue bridge",
        .addresses = &.{"192.168.1.10"},
        .port = 443,
        .attributes = "bridgeid=001788FFFE123456",
        .expires_mono_ms = 60_000,
    });
    const list = .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) };
    const hue = (try home.admin(rt, .discovery, list)).discovery.candidates.candidates[0];
    const button = (try home.admin(rt, .setup, .{ .action = "start", .integration = "hue", .candidate_id = hue.id })).setup.step;
    const paired = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = button.setup_id,
        .step_token = button.step.physical_button.step_token,
        .input = .{ .type = "confirmation", .confirmed = true },
    })).setup.step.step;
    try std.testing.expect(paired == .completion);
    _ = try rt.discovery_engine.onAdvertisement(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_kizboxdev._tcp.local.",
        .instance_name = "TaHoma",
        .addresses = &.{"192.168.1.20"},
        .port = 8443,
        .attributes = "gatewayid=tahoma-fixture-001;model=TaHomaSwitch;dm=1",
        .expires_mono_ms = 60_000,
    });
    const somfy = (try home.admin(rt, .discovery, list)).discovery.candidates.candidates[0];
    const form = (try home.admin(rt, .setup, .{ .action = "start", .integration = "somfy", .candidate_id = somfy.id })).setup.step;
    const rejected = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = form.setup_id,
        .step_token = form.step.typed_form.step_token,
        .input = .{ .type = "fields", .values = .{ .developer_token = "tahoma-dev-token-fixture-01" } },
    })).setup.step.step;
    try server.finish();
    try std.testing.expect(rejected == .recoverable_failure);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances WHERE integration='somfy';"));
}

test "retained SQLite intent survives RAM dedup expiry without a second write" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?.id;
    var request = core.CommandRequest.absolute(core.Actor.localOwner(), @splat(21), power, .{ .boolean = true }, null, 31_000);
    try std.testing.expectEqual(core.CommandStatus.accepted, (try rt.engine.submitCommand(request)).status);
    try home.tick(rt, 1);
    const completed = try dbCount(rt, "SELECT completed_utc_ms FROM commands WHERE status='confirmed';");
    try home.tick(rt, 86_400_001);
    request.deadline_mono_ms = rt.engine.clock.mono_ms + 30_000;
    const replay = try rt.engine.submitCommand(request);
    try std.testing.expect(replay.deduplicated);
    try std.testing.expectEqual(core.CommandStatus.confirmed, replay.status);
    // Even when the initial lookup misses, SQLite's insert result is final.
    rt.engine.ports.persistence.load_fn = null;
    const raced = try rt.engine.submitCommand(request);
    try std.testing.expect(raced.deduplicated);
    try std.testing.expectEqual(core.CommandStatus.confirmed, raced.status);
    request.kind = .{ .absolute = .{ .boolean = false } };
    try std.testing.expectEqual(core.Reason.duplicate_id, (try rt.engine.submitCommand(request)).reason);
    try home.tick(rt, 86_400_002);
    try std.testing.expectEqual(@as(u64, 1), rt.simulator.?.writeCount());
    try std.testing.expectEqual(completed, try dbCount(rt, "SELECT completed_utc_ms FROM commands WHERE status='confirmed';"));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM latest WHERE pending_command_id IS NOT NULL;"));
}

test "manual overrides gate admission and pending dispatch through durable expiry" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
    var request = core.CommandRequest.absolute(core.Actor.localOwner(), @splat(1), power.id, .{ .boolean = true }, null, 31_000);
    try std.testing.expectEqual(core.CommandStatus.accepted, (try rt.engine.submitCommand(request)).status);
    try rt.setOverride(.{
        .id = "hold",
        .owner = "owner",
        .capability_id = power.id,
        .expires_utc_ms = stage3_utc_base + 1_000,
    }, rt.engine.clock);
    try home.tick(rt, 1);
    try std.testing.expectEqual(core.Reason.manual_override, rt.engine.getCommandOutcome(request.actor.principal, request.command_id).?.reason);
    request.command_id = @splat(2);
    try std.testing.expectEqual(core.Reason.manual_override, (try rt.engine.submitCommand(request)).reason);
    const write = h.Write{
        .command_id = request.command_id,
        .key = power.key(),
        .value = .{ .boolean = true },
        .deadline_mono_ms = request.deadline_mono_ms,
    };
    try std.testing.expectError(error.Unauthorized, rt.engine.ports.executor.execute(.{
        .command_id = write.command_id,
        .target = power.id,
        .capability = power.id,
        .key = write.key,
        .value = write.value,
        .write = write,
        .deadline_mono_ms = write.deadline_mono_ms,
        .now_mono_ms = rt.engine.clock.mono_ms,
    }));
    try std.testing.expectError(error.Unauthorized, rt.engine.ports.readback.read(.{
        .command_id = write.command_id,
        .target = power.id,
        .capability = power.id,
        .key = write.key,
        .desired = write.value,
        .deadline_mono_ms = write.deadline_mono_ms,
        .now_mono_ms = rt.engine.clock.mono_ms,
    }));
    rt.storage.?.setInjectedFailure(.disk_full);
    try std.testing.expectError(error.StorageFailed, rt.clearOverride(power.id));
    try home.tick(rt, 1_000);
    request.command_id = @splat(3);
    try std.testing.expectEqual(core.Reason.manual_override, (try rt.engine.submitCommand(request)).reason);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM overrides;"));
    try std.testing.expectEqual(@as(u64, 0), rt.simulator.?.writeCount());
    rt.storage.?.setInjectedFailure(.none);
    const allowed = try stage4Command(rt, "after-expiry", power, .{ .boolean = true });
    try std.testing.expectEqual(core.CommandStatus.confirmed, allowed.status);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM overrides;"));
    try std.testing.expectEqual(@as(u64, 1), rt.simulator.?.writeCount());
}

test "remote RGB policy round trips exact colors and cannot release the kill switch" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const rgb = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .rgb).?;
    const target = std.fmt.bytesToHex(rgb.id.bytes, .lower);
    const palette = [_][3]u8{ .{ 7, 81, 255 }, .{ 88, 55, 14 } };
    const set = .{
        .action = "set_targets",
        .enabled = true,
        .targets = .{.{ .target = target[0..], .allowed_values = .{ .{ 7, 81, 255 }, .{ 88, 55, 14 } } }},
    };
    try std.testing.expect((try home.admin(rt, .remote, set)).remote == .ok);
    const status = (try home.admin(rt, .remote, .{ .action = "status" })).remote.status;
    try std.testing.expectEqual(@as(usize, 1), status.targets.len);
    try std.testing.expectEqual(palette.len, status.targets[0].allowed_values.len);
    const grant = rt.engine.policy.targetGrant(rgb.id).?;
    for (palette, status.targets[0].allowed_values) |color, value| {
        try std.testing.expectEqual(color, value.rgb);
        try std.testing.expect(grant.remote_domain.accepts(.{ .rgb = color }));
    }
    const black = h.Value{ .rgb = .{ 0, 0, 0 } };
    try std.testing.expect(!grant.remote_domain.accepts(black));
    try std.testing.expect(grant.domain.accepts(black));
    _ = try home.admin(rt, .remote, .{ .action = "kill_switch", .engage = true });
    const version = rt.engine.policy.version;
    rt.engine.policy.setRemoteEnabled(true);
    try std.testing.expectError(error.RemoteDisabled, rt.engine.policy.configureTarget(rgb.id, rgb.descriptor, .any, .{ .remote = true }));
    const rejected = try home.admin(rt, .remote, set);
    try std.testing.expectEqualStrings("forbidden", rejected.@"error".code);
    try std.testing.expect(rt.engine.policy.remote_kill_switch and !rt.engine.policy.remote_enabled);
    try std.testing.expectEqual(version, rt.engine.policy.version);
    try std.testing.expect(rt.engine.policy.targetGrant(rgb.id).?.remote);
    _ = try home.admin(rt, .remote, .{ .action = "kill_switch", .engage = false });
    try std.testing.expect(!rt.engine.policy.remote_kill_switch and !rt.engine.policy.remote_enabled);
    try std.testing.expect((try home.admin(rt, .remote, set)).remote == .ok);
    try std.testing.expect(rt.engine.policy.remote_enabled);
}

test "diagnostic AI proposals and drafts distinguish Hue capabilities sharing an endpoint without checkpointing" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    const alloc = std.testing.allocator;
    const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
    const motion = findRuntimeCapabilityByEndpoint(rt, "motion-1", .motion).?;
    const opts = runtime.runtime_ai.CliOptions{ .db_path = home.options.db_path, .sim_fake = true };
    rt.storage.?.flush();
    const before = rt.storage.?.stats().wal_size_bytes;
    try std.testing.expect(before > 0);
    const text = try runtime.runtime_ai.proposeCli(alloc, std.testing.io, opts, "Turn on the light");
    defer alloc.free(text);
    const result = try std.json.parseFromSliceLeaky(std.json.Value, home.arena.allocator(), text, .{});
    const proposal = result.object.get("proposals").?.array.items[0].object;
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(power.id.bytes, .lower), proposal.get("capability_id").?.string);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(power.device_id.bytes, .lower), proposal.get("device_id").?.string);
    const draft = try runtime.runtime_ai.draftRuleCli(alloc, std.testing.io, opts, "Light on when motion is detected");
    defer alloc.free(draft);
    const rule_doc = try std.json.parseFromSliceLeaky(std.json.Value, home.arena.allocator(), draft, .{});
    const rule = rule_doc.object.get("rule").?.object;
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(motion.id.bytes, .lower), rule.get("when").?.object.get("cap").?.string);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(power.id.bytes, .lower), rule.get("then").?.array.items[0].object.get("cap").?.string);
    try std.testing.expectEqual(before, rt.storage.?.stats().wal_size_bytes);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM commands;"));
    try std.testing.expectEqual(@as(u64, 0), rt.simulator.?.writeCount());
}

test "archive transport retries wait for monotonic deadlines while IPC remains responsive" {
    const archive = @import("archive");
    const FailingHub = struct {
        calls: usize = 0,
        fn send(ctx: *anyopaque, _: *const archive.Request, sink: *archive.ByteSink) anyerror!archive.Response {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            sink.beginResponse(503);
            return .{ .status = 503 };
        }
    };
    var hub = FailingHub{};
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.config_path = null;
    home.options.archive_seal_interval_ms = 1_000;
    home.options.archive_upload_interval_ms = 1;
    home.options.archive_bucket = "home-fixture";
    home.options.archive_hub_endpoint = "hub.invalid";
    home.options.archive_tls_ca_path = "/test/ca.pem";
    home.options.archive_injected_transport = .{ .ptr = &hub, .send_fn = FailingHub.send };
    try home.env.put("HOME_ARCHIVE_TOKEN", "test-token");
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    _ = try rt.storage.?.appendEvent(.{ .utc_ms = stage3_utc_base, .kind = "test_event" });
    const day = 86_400_000;
    try home.tick(rt, day);
    try std.testing.expectEqual(@as(usize, 1), hub.calls);
    try home.tick(rt, day + 249);
    try std.testing.expectEqual(@as(usize, 1), hub.calls);
    try std.testing.expectEqualStrings(rt.epoch, (try home.snapshot(rt)).epoch);
    try home.tick(rt, day + 250);
    try std.testing.expectEqual(@as(usize, 2), hub.calls);
    try home.tick(rt, day + 749);
    try std.testing.expectEqual(@as(usize, 2), hub.calls);
    try home.tick(rt, day + 750);
    try std.testing.expectEqual(@as(usize, 3), hub.calls);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM archive_jobs WHERE status='sealed';"));
}

test "archive retry backoff starts after a slow failed upload" {
    const archive = @import("archive");
    const day = 86_400_000;
    const AdvancingHub = struct {
        calls: usize = 0,
        clock_path: []const u8,
        clock_mono_ms: u64,
        clock_utc_ms: u64,
        fn send(ctx: *anyopaque, _: *const archive.Request, sink: *archive.ByteSink) anyerror!archive.Response {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            if (self.calls == 1) {
                try writeSimClock(self.clock_path, self.clock_mono_ms, self.clock_utc_ms);
            }
            sink.beginResponse(503);
            return .{ .status = 503 };
        }
    };
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    var hub = AdvancingHub{
        .clock_path = home.options.sim_clock_path.?,
        .clock_mono_ms = 1_000 + day + 5_000,
        .clock_utc_ms = stage3_utc_base + day + 5_000,
    };
    home.options.config_path = null;
    home.options.archive_seal_interval_ms = 1_000;
    home.options.archive_upload_interval_ms = 1;
    home.options.archive_bucket = "home-fixture";
    home.options.archive_hub_endpoint = "hub.invalid";
    home.options.archive_tls_ca_path = "/test/ca.pem";
    home.options.archive_injected_transport = .{ .ptr = &hub, .send_fn = AdvancingHub.send };
    try home.env.put("HOME_ARCHIVE_TOKEN", "test-token");
    const rt = try home.start();
    defer rt.deinit();
    _ = try rt.storage.?.appendEvent(.{ .utc_ms = stage3_utc_base, .kind = "test_event" });
    try home.tick(rt, day);
    try std.testing.expectEqual(@as(usize, 1), hub.calls);
    try home.tick(rt, day + 5_249);
    try std.testing.expectEqual(@as(usize, 1), hub.calls);
    try home.tick(rt, day + 5_250);
    try std.testing.expectEqual(@as(usize, 2), hub.calls);
}

test "boot rejects corrupt or unreadable credentials and never overwrites the original" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const path = home.options.secret_store_path.?;
    const broken = "{\"hue:clip_v2\":\"partial";
    try writeTestText(path, broken);
    try std.testing.expectError(error.InvalidConfig, home.start());
    try std.testing.expectEqualStrings(broken, try readTestText(home.arena.allocator(), path));
    home.options.secret_store_path = home.options.socket_dir;
    try std.testing.expectError(error.InvalidConfig, home.start());
}

test "failed credential fsync keeps the previous file and rolls back pairing" {
    const Fault = struct {
        fn failSync(_: ?*anyopaque, _: std.Io.File) std.Io.File.SyncError!void {
            return error.NoSpaceLeft;
        }
    };
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.config_path = null;
    try writeTestText(home.options.simulator_state_path.?, stage4_daikin_runtime_state);
    const path = home.options.secret_store_path.?;
    const original = try readTestText(home.arena.allocator(), path);
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const form = try startManualDaikin(&home, rt);
    const original_io = rt.io;
    var fault_io = rt.io.vtable.*;
    fault_io.fileSync = Fault.failSync;
    rt.io.vtable = &fault_io;
    defer rt.io = original_io;
    const result = try submitDaikinForm(&home, rt, form, .{
        .device_id = "unit-living",
        .protocol = "onecta_cloud",
        .cloud_account = "onecta-account-1",
        .model = "FTXM25R",
        .firmware = "1.2.3",
        .controller = "BRP069B41",
        .outdoor_group = "OUT-1",
        .room = "Living room",
        .enabled = true,
        .min_temperature = "160",
        .max_temperature = "240",
        .onecta_token = "fixture-onecta-token",
        .cloud_consent = true,
    });
    try std.testing.expectEqualStrings("Device credential could not be stored.", result.recoverable_failure.message);
    try std.testing.expectEqualStrings(original, try readTestText(home.arena.allocator(), path));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
    var iter = home.tmp.dir.iterate();
    while (try iter.next(std.testing.io)) |entry| {
        try std.testing.expect(!std.mem.endsWith(u8, entry.name, ".tmp"));
    }
}

test "boot applies LAN destination policy to both owner config and persisted instances" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const config =
        \\{"integration":"hue","external_id":"001788fffe123456","endpoint":"::ffff:6464:64c8","port":443}
    ;
    try writeTestText(home.options.config_path.?, "[" ++ config ++ "]");
    try std.testing.expectError(error.InvalidConfig, home.start());
    home.options.config_path = null;
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.storage.?.putInstance(.{
            .id = core.state.instanceId("hue", "001788fffe123456"),
            .integration = "hue",
            .external_id = "001788fffe123456",
            .config_json = config,
        });
    }
    try std.testing.expectError(error.InvalidConfig, home.start());
}

test "owner IPC rules validate, hot reload, survive restart and retain optimistic revisions" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const alloc = home.arena.allocator();
    home.options.rules_path = try std.fs.path.join(alloc, &.{ home.options.socket_dir, "rules.json" });
    home.options.refresh_interval_ms = 100;
    try writeTestText(home.options.rules_path.?,
        \\{"rules":[],"scenes":[{"id":"hall","steps":[{"cap":"lamp-1","set":true}]}]}
    );
    const trigger = .{ .cap = "motion-1", .becomes = true };
    const rule = .{ .v = 1, .id = "occupied", .when = trigger, .then = .{.{ .scene = "hall" }} };
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const put = .{ .action = "put", .expected_revision = "0", .rule = rule };
        const saved = (try home.admin(rt, .rules, put)).rules.put_result;
        try std.testing.expectEqual(@as(u64, 1), saved.revision);
        const doc = try std.json.parseFromSliceLeaky(std.json.Value, alloc, saved.rule, .{});
        try std.testing.expectEqualStrings("occupied", doc.object.get("id").?.string);
        try std.testing.expectEqualStrings("conflict", (try home.admin(rt, .rules, put)).@"error".code);
        inline for (.{ .{ .cap = "missing", .set = true }, .{ .cap = "motion-1", .set = true }, .{ .scene = "missing" } }) |step| {
            const invalid = try home.admin(rt, .rules, .{
                .action = "put",
                .expected_revision = "0",
                .rule = .{ .v = 1, .id = "bad", .when = trigger, .then = .{step} },
            });
            try std.testing.expectEqualStrings("invalid_value", invalid.@"error".code);
        }
        try writeStage3SimState(alloc, home.options.simulator_state_path.?, false, true, true, 10);
        try home.tick(rt, 1_000);
        try std.testing.expect(try simLampOn(alloc, home.options.simulator_state_path.?));
        try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM rules WHERE owner='local-owner' AND version=1;"));
    }
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const listed = (try home.admin(rt, .rules, .{ .action = "list" })).rules.list_result;
        try std.testing.expectEqual(@as(usize, 1), listed.len);
        try std.testing.expectEqualStrings("occupied", listed[0].id);
        try std.testing.expectEqual(@as(u64, 1), listed[0].revision);
        const saved = try home.admin(rt, .rules, .{ .action = "put", .expected_revision = "1", .rule = rule });
        try std.testing.expectEqual(@as(u64, 2), saved.rules.put_result.revision);
        const stale = try home.admin(rt, .rules, .{ .action = "delete", .rule_id = "occupied", .expected_revision = "1" });
        try std.testing.expectEqualStrings("conflict", stale.@"error".code);
        const deletion = .{ .action = "delete", .rule_id = "occupied", .expected_revision = "2" };
        try std.testing.expectEqualStrings("occupied", (try home.admin(rt, .rules, deletion)).rules.delete_result.rule_id);
        try std.testing.expectEqualStrings("conflict", (try home.admin(rt, .rules, deletion)).@"error".code);
        try std.testing.expect(!rt.rule_engine.hasRule("occupied"));
    }
    try writeTestText(home.options.rules_path.?, "[]");
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    try std.testing.expectEqual(@as(usize, 0), (try home.admin(rt, .rules, .{ .action = "list" })).rules.list_result.len);
}

test "owner edits and deletes of file-seeded rules take precedence on subsequent boots" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.rules_path = try std.fs.path.join(home.arena.allocator(), &.{ home.options.socket_dir, "seed.json" });
    try writeStage3Rules(home.options.rules_path.?);
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const seed = (try home.admin(rt, .rules, .{ .action = "list" })).rules.list_result[0];
        try std.testing.expectEqualStrings("hallway", seed.id);
        const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
        var target_buf: [32]u8 = undefined;
        const replacement = .{
            .action = "put",
            .expected_revision = "1",
            .rule = .{ .v = 1, .id = "hallway", .when = .{ .cap = "motion-1", .becomes = true }, .then = .{.{ .cap = runtime.encodePublicId(power.id, &target_buf), .set = false }} },
        };
        rt.storage.?.setInjectedFailure(.disk_full);
        const failure = try home.admin(rt, .rules, replacement);
        rt.storage.?.setInjectedFailure(.none);
        try std.testing.expectEqualStrings("unavailable", failure.@"error".code);
        try std.testing.expectEqual(@as(u64, 2), (try home.admin(rt, .rules, replacement)).rules.put_result.revision);
    }
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const edited = (try home.admin(rt, .rules, .{ .action = "list" })).rules.list_result[0];
        try std.testing.expectEqual(@as(u64, 2), edited.revision);
        const removed = try home.admin(rt, .rules, .{ .action = "delete", .rule_id = edited.id, .expected_revision = "2" });
        try std.testing.expectEqualStrings(edited.id, removed.rules.delete_result.rule_id);
    }
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    try std.testing.expectEqual(@as(usize, 0), (try home.admin(rt, .rules, .{ .action = "list" })).rules.list_result.len);
}

test "missing and blank rules files leave SQLite rules authoritative" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.rules_path = try std.fs.path.join(home.arena.allocator(), &.{ home.options.socket_dir, "rules.json" });
    for ([_]?[]const u8{ null, "", " \n", "[]" }) |text| {
        if (text) |source| try writeTestText(home.options.rules_path.?, source);
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        try std.testing.expectEqual(@as(usize, 0), (try home.admin(rt, .rules, .{ .action = "list" })).rules.list_result.len);
    }
}

test "owner IPC history reads durable samples across restart, pages ties and returns the last value per bucket" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    var target_buf: [32]u8 = undefined;
    {
        const rt = try home.start();
        defer rt.deinit();
        const cap = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
        _ = runtime.encodePublicId(cap.id, &target_buf);
        for ([_]u64{ 10_000, 10_000, 66_000, 130_000 }, 0..) |ts, i| {
            _ = try rt.storage.?.observe(.{
                .capability_id = cap.id,
                .value = .{ .boolean = i == 1 or i == 3 },
                .quality = if (i == 1) .estimated else .confirmed,
                .observed_utc_ms = ts,
                .observation_seq = i,
            });
        }
    }
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const first = (try home.history(rt, &target_buf, "raw", null, 1)).history.rows;
    try std.testing.expect(!first.rows[0].value.boolean);
    try std.testing.expectEqual(@as(u64, 10_000), first.rows[0].ts_utc_ms);
    const second = (try home.history(rt, &target_buf, "raw", first.next_cursor.?, 1)).history.rows;
    try std.testing.expect(second.rows[0].value.boolean);
    try std.testing.expectEqual(h.Quality.estimated, second.rows[0].quality);
    const bucket = (try home.history(rt, &target_buf, "1m", null, 1)).history.rows;
    try std.testing.expectEqualStrings("cursor-0", bucket.next_cursor.?);
    try std.testing.expectEqual(@as(u64, 0), bucket.rows[0].ts_utc_ms);
    try std.testing.expect(bucket.rows[0].value.boolean);
    try std.testing.expectEqual(h.Quality.estimated, bucket.rows[0].quality);
    const rest = (try home.history(rt, &target_buf, "1m", bucket.next_cursor.?, 2_000)).history.rows;
    try std.testing.expectEqual(@as(usize, 2), rest.rows.len);
    try std.testing.expectEqual(@as(u64, 60_000), rest.rows[0].ts_utc_ms);
    try std.testing.expect(!rest.rows[0].value.boolean);
    try std.testing.expect(rest.next_cursor == null);
    for ([_][]const u8{ "5m", "1h", "hourly", "daily" }) |resolution| {
        const page = (try home.history(rt, &target_buf, resolution, null, 2_000)).history.rows;
        try std.testing.expectEqual(@as(usize, 1), page.rows.len);
        try std.testing.expect(page.rows[0].value.boolean);
        try std.testing.expect(page.next_cursor == null);
    }
    try std.testing.expectEqualStrings("invalid_value", (try home.history(rt, "00000000000000000000000000000000", "raw", null, 2)).@"error".code);
    try std.testing.expectEqualStrings("invalid_value", (try home.history(rt, &target_buf, "1m", "cursor-5", 2)).@"error".code);
    try std.testing.expectEqualStrings("invalid_request", (try home.history(rt, &target_buf, "raw", null, 2_001)).@"error".code);
    const inverted = try home.admin(rt, .history, .{
        .action = "query",
        .target = @as([]const u8, &target_buf),
        .start_utc_ms = 9,
        .end_utc_ms = 8,
        .resolution = "raw",
        .cursor = @as(?[]const u8, null),
        .limit = 1,
    });
    try std.testing.expectEqualStrings("invalid_value", inverted.@"error".code);
}

test "history buckets return the last typed value from retained hourly and daily summaries" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const storage = rt.storage.?;
    const cap = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .brightness).?;
    var target_buf: [32]u8 = undefined;
    const target = runtime.encodePublicId(cap.id, &target_buf);
    const day = 86_400_000;
    _ = try storage.observe(.{ .capability_id = cap.id, .observed_utc_ms = 5, .observation_seq = 1, .value = .{ .integer = 20 } });
    _ = try storage.observe(.{ .capability_id = cap.id, .observed_utc_ms = 30_000, .observation_seq = 2, .value = .{ .integer = 80 }, .quality = .estimated });
    _ = try storage.buildHistorySummaries(.{
        .now_ms = 2 * day,
        .range_start_utc_ms = 0,
        .range_end_utc_ms = day,
        .capability_id = cap.id,
    });
    _ = try storage.purgeHistory(.{ .now_ms = 32 * day });
    try std.testing.expectEqual(@as(usize, 0), (try home.history(rt, target, "raw", null, 2)).history.rows.rows.len);
    for ([_][]const u8{ "1h", "daily" }) |resolution| {
        const page = (try home.admin(rt, .history, .{
            .action = "query",
            .target = target,
            .start_utc_ms = 0,
            .end_utc_ms = day - 1,
            .resolution = resolution,
            .cursor = @as(?[]const u8, null),
            .limit = 1,
        })).history.rows;
        try std.testing.expectEqual(@as(usize, 1), page.rows.len);
        try std.testing.expectEqual(@as(i64, 80), page.rows[0].value.integer);
        try std.testing.expectEqual(h.Quality.estimated, page.rows[0].quality);
        try std.testing.expectEqual(@as(u64, 0), page.rows[0].ts_utc_ms);
        try std.testing.expect(page.next_cursor == null);
    }
}

test "owner names one device, not its integration, across inventory refresh and restart" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.reconcile_interval_ms = 100;
    var device_id: [32]u8 = undefined;
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const lamp = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
        _ = runtime.encodePublicId(lamp.device_id, &device_id);
        const initial = try PolledSnapshot.request(&home, rt, "local", 0, .full);
        const original = for (initial.part.devices) |device| {
            if (std.mem.eql(u8, device.id, &device_id)) break device.name;
        } else return error.MissingDevice;
        const rename = .{
            .action = "rename_device",
            .device_id = @as([]const u8, &device_id),
            .expected_epoch = initial.part.epoch,
            .expected_name = original,
            .name = "Lave-Linge",
        };
        var stale = rename;
        stale.expected_epoch = "other-boot";
        try std.testing.expectEqualStrings("conflict", (try home.admin(rt, .instances, stale)).@"error".code);
        rt.storage.?.setInjectedFailure(.disk_full);
        const failed = try home.admin(rt, .instances, rename);
        rt.storage.?.setInjectedFailure(.none);
        try std.testing.expectEqualStrings("unavailable", failed.@"error".code);
        _ = try PolledSnapshot.request(&home, rt, initial.part.epoch, initial.cursor, .same);
        try std.testing.expectEqual(0, try dbCount(rt, "SELECT count(*) FROM devices WHERE alias IS NOT NULL;"));

        const receipt = (try home.admin(rt, .instances, rename)).instances.renamed_device;
        try std.testing.expectEqualStrings(&device_id, receipt.device_id);
        try std.testing.expectEqualStrings("Lave-Linge", receipt.name);
        const updated = try PolledSnapshot.request(&home, rt, initial.part.epoch, initial.cursor, .full);
        for (initial.part.devices, updated.part.devices) |before, after| {
            try std.testing.expectEqualStrings(before.id, after.id);
            try std.testing.expectEqualStrings(if (std.mem.eql(u8, before.id, &device_id)) "Lave-Linge" else before.name, after.name);
        }
        for (rt.replication.?.state.devices.items) |device| {
            if (!std.mem.eql(u8, device.id, &device_id)) continue;
            try std.testing.expectEqualStrings("Lave-Linge", device.name);
            break;
        } else return error.MissingDevice;
        try std.testing.expectEqualStrings("conflict", (try home.admin(rt, .instances, rename)).@"error".code);
        try std.testing.expectEqual(0, rt.simulator.?.writeCount());
        try writeTestText(home.options.simulator_state_path.?,
            \\{"version":1,"writes":0,"hue":{"bridge_name":"Stage3 Bridge","lights":[{"id":"lamp-1","device_id":"dev-lamp-1","name":"Changed by vendor","on":false,"brightness":50,"mirek":350,"xy":[0.4573,0.41]}],"sensors":[]}}
        );
        try home.tick(rt, 100);
        const refreshed = try home.snapshot(rt);
        try std.testing.expectEqual(1, refreshed.devices.len);
        try std.testing.expectEqualStrings("Lave-Linge", refreshed.devices[0].name);
    }
    const restored = try home.start();
    defer restored.deinit();
    try restored.startServer();
    const snapshot = try home.snapshot(restored);
    try std.testing.expectEqualStrings(&device_id, snapshot.devices[0].id);
    try std.testing.expectEqualStrings("Lave-Linge", snapshot.devices[0].name);
    try std.testing.expectEqual(1, try dbCount(restored, "SELECT count(*) FROM devices WHERE alias = 'Lave-Linge' AND revision = 1;"));
    try std.testing.expectEqual(0, restored.simulator.?.writeCount());
}

test "owner IPC instance settings commit together and block local and rule writes after restart" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const area_id = core.state.areaId("hall");
    var area_buf: [32]u8 = undefined;
    const area = runtime.encodePublicId(area_id, &area_buf);
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.storage.?.putArea(.{ .id = area_id, .name = "Hall" });
    }
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const instance = (try home.admin(rt, .instances, .{ .action = "list" })).instances.list_result[0];
        try std.testing.expectEqualStrings("hue", instance.integration);
        try std.testing.expect(instance.enabled and instance.status == .connected and instance.area_id == null);
        const patch = .{ .action = "patch", .instance_id = instance.id, .patch = .{
            .area_id = area,
            .enabled = false,
            .request_reauthentication = true,
        } };
        rt.storage.?.setInjectedFailure(.disk_full);
        const failed = try home.admin(rt, .instances, patch);
        rt.storage.?.setInjectedFailure(.none);
        try std.testing.expectEqualStrings("unavailable", failed.@"error".code);
        try std.testing.expect((try home.admin(rt, .instances, .{ .action = "list" })).instances.list_result[0].enabled);
        const changed = (try home.admin(rt, .instances, patch)).instances.patched.instance;
        try std.testing.expect(!changed.enabled and changed.status == .reauth_required);
        try std.testing.expectEqualStrings(area, changed.area_id.?);
        const snapshot = try home.snapshot(rt);
        for (snapshot.devices) |device| try std.testing.expectEqualStrings(area, device.area_id.?);
        for (snapshot.descriptors) |descriptor| try std.testing.expectEqual(h.Access.read, descriptor.access);
    }
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const current = (try home.admin(rt, .instances, .{ .action = "list" })).instances.list_result[0];
    try std.testing.expect(!current.enabled and current.status == .reauth_required);
    try std.testing.expectEqualStrings(area, current.area_id.?);
    const invalid_area = try home.admin(rt, .instances, .{
        .action = "patch",
        .instance_id = current.id,
        .patch = .{ .area_id = "00000000000000000000000000000000", .enabled = true },
    });
    try std.testing.expectEqualStrings("invalid_value", invalid_area.@"error".code);
    const partial = try home.admin(rt, .instances, .{
        .action = "patch",
        .instance_id = current.id,
        .patch = .{ .request_reauthentication = false },
    });
    const disabled = partial.instances.patched.instance;
    try std.testing.expect(!disabled.enabled and disabled.status == .disconnected);
    try std.testing.expectEqualStrings(area, disabled.area_id.?);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM devices WHERE area_id IS NULL;"));
    const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
    for ([_]core.Actor{ core.Actor.localOwner(), .{ .channel = .rule, .principal = .{ .kind = .rule } } }, 1..) |actor, i| {
        const outcome = try rt.engine.submitCommand(core.CommandRequest.absolute(
            actor,
            @splat(@intCast(i)),
            power.id,
            .{ .boolean = true },
            power.state.revision,
            rt.clock_view.mono_ms + 10_000,
        ));
        try std.testing.expectEqual(core.CommandStatus.rejected, outcome.status);
    }
    try home.tick(rt, 50);
    try std.testing.expectEqual(@as(u64, 0), rt.simulator.?.writeCount());
    const restored = try home.admin(rt, .instances, .{ .action = "patch", .instance_id = current.id, .patch = .{
        .area_id = @as(?[]const u8, null),
        .request_reauthentication = false,
        .enabled = true,
    } });
    const view = restored.instances.patched.instance;
    try std.testing.expect(view.enabled and view.status == .connected and view.area_id == null);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM devices WHERE area_id IS NOT NULL;"));
    _ = try stage4Command(rt, "re-enabled", power, .{ .boolean = true });
    try std.testing.expect(try simLampOn(home.arena.allocator(), home.options.simulator_state_path.?));
}

test "discovery ignores survive restart by identity and can be restored at a new address" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const candidates = .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) };
    for ([_][]const u8{ "192.168.1.55", "192.168.1.56" }, 0..) |address, i| {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        _ = try rt.discovery_engine.onAdvertisement(.{
            .transport = .mdns,
            .interface = "eth0",
            .service_type = "_hue._tcp.local.",
            .instance_name = "other",
            .addresses = &.{address},
            .port = 443,
            .attributes = "bridgeid=001788fffeabcdef",
            .expires_mono_ms = 60_000,
        });
        if (i == 0) {
            const found = (try home.admin(rt, .discovery, candidates)).discovery.candidates.candidates;
            try std.testing.expectEqual(@as(usize, 1), found.len);
            const ignored = try home.admin(rt, .discovery, .{ .action = "set_ignore", .candidate_id = found[0].id, .ignored = true });
            try std.testing.expect(ignored.discovery.ignore_result.ignored);
        }
        try std.testing.expectEqual(@as(usize, 0), (try home.admin(rt, .discovery, candidates)).discovery.candidates.candidates.len);
        const hidden = (try home.admin(rt, .discovery, .{ .action = "ignored" })).discovery.ignored_result.candidates;
        try std.testing.expectEqual(@as(usize, 1), hidden.len);
        try std.testing.expectEqualStrings(address, hidden[0].addresses[0]);
        if (i == 1) {
            const restored = try home.admin(rt, .discovery, .{ .action = "set_ignore", .candidate_id = hidden[0].id, .ignored = false });
            try std.testing.expect(!restored.discovery.ignore_result.ignored);
            try std.testing.expectEqual(@as(usize, 1), (try home.admin(rt, .discovery, candidates)).discovery.candidates.candidates.len);
            try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM ignored;"));
        }
    }
}

test "admin IPC rejects wrong identities, response bodies, unknown fields and malformed shapes" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const handler = struct {
        fn denied(_: ?*anyopaque, _: *ipc.Call) ipc.HandlerError!void {
            return error.Denied;
        }
    }.denied;
    for ([_]ipc.EnvelopeKind{ .rules, .history, .instances, .commands, .discovery }) |kind| {
        try std.testing.expectError(error.Denied, rt.server.?.registerHandler(.remote, .remote_connector, kind, null, handler));
        try std.testing.expectError(error.Denied, rt.server.?.registerHandler(.local, .archive_worker, kind, null, handler));
    }
    try std.testing.expectEqualStrings("invalid_request", (try home.admin(rt, .rules, .{ .action = "list", .owner = "x" })).@"error".code);
    try std.testing.expectEqualStrings("invalid_request", (try home.admin(rt, .rules, .{ .action = "delete", .rule_id = "x", .expected_revision = 0 })).@"error".code);
    try std.testing.expectEqualStrings("invalid_request", (try home.admin(rt, .instances, .{ .action = "patch", .instance_id = "00000000000000000000000000000000", .patch = .{ .enabled = "false" } })).@"error".code);
    try std.testing.expectEqualStrings("invalid_request", (try home.admin(rt, .discovery, .{ .action = "locator_confirmed" })).@"error".code);
    try std.testing.expectEqualStrings("invalid_request", (try home.admin(rt, .discovery, .{ .action = "ignored", .extra = true })).@"error".code);
}

test "inventory reconciliation replaces projected topology and prunes abandoned challenges" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.reconcile_interval_ms = 100;
    const rt = try home.start();
    defer rt.deinit();
    const board = rt.replication.?;
    const removed = findRuntimeCapabilityByEndpoint(rt, "motion-1", .motion).?.id;
    const alloc = std.testing.allocator;
    try rt.replication_challenges.put(alloc, try alloc.dupe(u8, "expired"), .{
        .principal = try alloc.dupe(u8, "principal"),
        .credential_id = try alloc.dupe(u8, "credential"),
        .origin = try alloc.dupe(u8, "origin"),
        .rp_id = try alloc.dupe(u8, "rp"),
        .challenge = @splat(1),
        .expires_mono_ms = rt.clock_view.mono_ms + 100,
    });
    try writeTestText(home.options.simulator_state_path.?,
        \\{"version":1,"writes":0,"hue":{"bridge_name":"Stage3 Bridge","lights":[
        \\{"id":"lamp-1","device_id":"dev-lamp-1","name":"Hall lamp","on":false,"brightness":50,"mirek":350,"xy":[0.4573,0.41]},
        \\{"id":"lamp-2","device_id":"dev-lamp-2","name":"New lamp","on":true,"brightness":50,"mirek":350,"xy":[0.4573,0.41]}],"sensors":[]}}
    );
    try home.tick(rt, 100);
    try std.testing.expectEqual(@as(u32, 0), rt.replication_challenges.count());
    const added = findRuntimeCapabilityByEndpoint(rt, "lamp-2", .power).?;
    var saw_added = false;
    for (board.state.descriptors.items) |row| {
        const id = runtime.decodePublicId(row.target).?;
        try std.testing.expect(!id.eql(removed));
        if (id.eql(added.id)) saw_added = true;
    }
    try std.testing.expect(saw_added);
    for (board.state.devices.items) |row| {
        if (runtime.decodePublicId(row.id).?.eql(added.device_id)) break;
    } else return error.TestUnexpectedResult;
}

test "local command status resolves the socket owner and persists without replay" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const query = .{ .action = "status", .command_id = "018fd7e640b575a0972d44c2f78ccd78" };
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        try std.testing.expectEqualStrings("invalid_request", (try home.admin(rt, .commands, query)).@"error".code);
        const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
        var target_buf: [32]u8 = undefined;
        const command = try home.admin(rt, .command, .{
            .command_id = "018fd7e6-40b5-75a0-972d-44c2f78ccd78",
            .target = runtime.encodePublicId(power.id, &target_buf),
            .value = true,
            .expected_epoch = rt.epoch,
            .expected_revision = try std.fmt.allocPrint(home.arena.allocator(), "{d}", .{power.state.revision}),
        });
        try std.testing.expectEqual(ipc.CommandStatus.confirmed, command.result.status);
        const live = (try home.admin(rt, .commands, query)).commands.status_result;
        try std.testing.expectEqualStrings(query.command_id, live.command_id);
        try std.testing.expectEqual(command.result.status, live.status);
        const invalid = try home.admin(rt, .commands, .{ .action = "status", .command_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" });
        try std.testing.expectEqualStrings("invalid_request", invalid.@"error".code);
        const spoof = try home.admin(rt, .commands, .{ .action = "status", .command_id = query.command_id, .status = "failed" });
        try std.testing.expectEqualStrings("invalid_request", spoof.@"error".code);
    }
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const recovered = (try home.admin(rt, .commands, query)).commands.status_result;
    try std.testing.expectEqual(ipc.CommandStatus.confirmed, recovered.status);
    try std.testing.expectEqual(@as(u64, 1), rt.simulator.?.writeCount());
}

test "production Hub endpoint fails configuration even with a CA and no scheduled upload" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.archive_hub_endpoint = "https://hub.invalid";
    home.options.archive_tls_ca_path = "/test/ca.pem";
    try std.testing.expectError(error.InvalidConfig, home.start());
}

test "periodic inventory reconciliation preserves approved domains, scopes and live grants" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.reconcile_interval_ms = 100;
    const rt = try home.start();
    defer rt.deinit();
    const cap = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .brightness).?;
    const id = cap.id;
    const policy = &rt.engine.policy;
    try policy.configureTarget(id, cap.descriptor, .{ .integer_range = .{ .min = 15, .max = 45 } }, .{
        .local = true,
        .rule = true,
        .ai = true,
    });
    try policy.configureTarget(id, cap.descriptor, .{ .integer_range = .{ .min = 20, .max = 35 } }, .{ .remote = true });
    try rt.replication.?.setRemoteEnabled(true);
    const grant = try policy.issueRemoteGrant(rt.clock_view, .{ .kind = .remote }, @splat(1), @splat(2), &.{id}, 10_000);
    const version = policy.version;
    try home.tick(rt, 101);
    const target = policy.targetGrant(id).?;
    try std.testing.expect(target.local and target.rule and target.ai and target.remote);
    try std.testing.expect(target.domain.accepts(.{ .integer = 42 }));
    try std.testing.expect(!target.domain.accepts(.{ .integer = 50 }));
    try std.testing.expect(target.remote_domain.accepts(.{ .integer = 25 }));
    try std.testing.expect(!target.remote_domain.accepts(.{ .integer = 42 }));
    try std.testing.expectEqual(version, policy.version);
    try std.testing.expectEqual(@as(usize, 1), policy.remoteGrants().len);
    try std.testing.expectEqual(grant.id, policy.remoteGrants()[0].id);
}

fn settleObservations(rt: *runtime.Runtime) !void {
    // The test, not the event loop, provides a deterministic writer barrier.
    rt.storage.?.flush();
    try rt.stepOnce();
}

test "a runtime tick publishes a burst while SQLite is locked and reaps only committed observations" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    const lux = findRuntimeCapabilityByEndpoint(rt, "lux-1", .illuminance).?;
    const brightness = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .brightness).?;
    try settleObservations(rt);
    const key = core.state.idKey(lux.id);
    const durable = rt.last_persisted_revision.get(key).?;
    const before = rt.storage.?.stats().last_commit_seq;
    {
        var blocker = try st.sqlite.Db.open(rt.storage.?.path_z, st.sqlite.SQLITE_OPEN_READWRITE, 100);
        defer blocker.close();
        try blocker.exec("BEGIN IMMEDIATE;");
        _ = try rt.engine.observe(lux.id, .{ .integer = 77 }, .confirmed, stage3_utc_base + 10, .driver);
        _ = try rt.engine.observe(brightness.id, .{ .integer = 23 }, .confirmed, stage3_utc_base + 10, .driver);
        try home.tick(rt, 10);
        try home.tick(rt, 11);
        try std.testing.expectEqual(@as(usize, 2), rt.storage.?.stats().pending_ops);
        try std.testing.expectEqual(durable, rt.last_persisted_revision.get(key).?);
        try std.testing.expectEqual(@as(i64, 77), lux.state.reported.?.integer);
        try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM samples WHERE observed_utc_ms = 1700000000010;"));
    }
    try settleObservations(rt);
    try std.testing.expectEqual(lux.state.revision, rt.last_persisted_revision.get(key).?);
    const stats = rt.storage.?.stats();
    try std.testing.expectEqual(@as(usize, 0), stats.pending_ops);
    try std.testing.expectEqual(before + 1, stats.last_commit_seq);
    try std.testing.expectEqual(@as(i64, 2), try dbCount(
        rt,
        "SELECT count(*) FROM latest WHERE observed_utc_ms = 1700000000010 AND reported_int IN (77,23);",
    ));
}

test "queued equal-time samples and a synchronous readback keep distinct identities through shutdown and restart" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.poll_budget_ms = 0;
    {
        const rt = try home.start();
        defer rt.deinit();
        const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
        const lux = findRuntimeCapabilityByEndpoint(rt, "lux-1", .illuminance).?;
        _ = try rt.engine.observe(power.id, .{ .boolean = false }, .confirmed, stage3_utc_base + 20, .driver);
        try home.tick(rt, 20);
        const result = try stage4Command(rt, "same-time-readback", power, .{ .boolean = true });
        try std.testing.expectEqual(core.CommandStatus.confirmed, result.status);
        try std.testing.expectEqual(power.state.revision, rt.last_persisted_revision.get(core.state.idKey(power.id)).?);
        try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM latest WHERE observed_utc_ms = 1700000000020 AND reported_bool = 1 AND pending_command_id IS NULL;"));
        for ([_]i64{ 71, 72, 73 }) |value| {
            _ = try rt.engine.observe(lux.id, .{ .integer = value }, .confirmed, stage3_utc_base + 21, .driver);
            try home.tick(rt, 21);
        }
        // No explicit barrier: deinit must retain and drain every pending row.
    }
    try writeSimClock(home.options.sim_clock_path.?, 1_100, stage3_utc_base + 100);
    const rt = try home.start();
    defer rt.deinit();
    try std.testing.expectEqual(@as(i64, 2), try dbCount(rt, "SELECT count(*) FROM samples WHERE observed_utc_ms = 1700000000020 AND bool_value IS NOT NULL;"));
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT sum(bool_value) FROM samples WHERE observed_utc_ms = 1700000000020;"));
    try std.testing.expectEqual(@as(i64, 3), try dbCount(rt, "SELECT count(*) FROM samples WHERE observed_utc_ms = 1700000000021;"));
    try std.testing.expectEqual(@as(i64, 3), try dbCount(rt, "SELECT count(DISTINCT int_value) FROM samples WHERE observed_utc_ms = 1700000000021 AND int_value BETWEEN 71 AND 73;"));
    try std.testing.expectEqual(@as(u64, 1), rt.simulator.?.writeCount());
}

test "writer saturation leaves control slots and retries the refused sample exactly once" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    try settleObservations(rt);
    const storage = rt.storage.?;
    const lux = findRuntimeCapabilityByEndpoint(rt, "lux-1", .illuminance).?;
    const key = core.state.idKey(lux.id);
    const durable = rt.last_persisted_revision.get(key).?;
    const capacity = storage.config.max_queue;
    const pressure = try std.testing.allocator.alloc(st.Request, capacity);
    defer std.testing.allocator.free(pressure);
    var control = st.Request{ .op = .{ .inspect = {} } };
    {
        defer storage.flush();
        var blocker = try st.sqlite.Db.open(storage.path_z, st.sqlite.SQLITE_OPEN_READWRITE, 100);
        defer blocker.close();
        try blocker.exec("BEGIN IMMEDIATE;");
        // The first immediate write blocks the writer before it can drain
        // the telemetry behind it. Leave one slot for an unreserved caller.
        pressure[0] = .{ .op = .{ .put_area = .{ .id = .{ .bytes = @splat(1) }, .name = "Hall" } } };
        try storage.submit(&pressure[0]);
        for (pressure[1 .. capacity - 1]) |*request| {
            request.* = .{ .op = .{ .event = .{ .utc_ms = stage3_utc_base, .kind = "pressure" } } };
            try storage.submit(request);
        }
        _ = try rt.engine.observe(lux.id, .{ .integer = 76 }, .confirmed, stage3_utc_base + 10, .driver);
        try home.tick(rt, 10);
        try std.testing.expectEqual(@as(u64, 1), rt.observation_flush_failures);
        try std.testing.expectEqual(durable, rt.last_persisted_revision.get(key).?);
        try storage.submit(&control);
    }
    _ = try storage.wait(&control);
    try home.tick(rt, 259);
    try std.testing.expectEqual(@as(usize, 0), storage.stats().pending_ops);
    try home.tick(rt, 260);
    try settleObservations(rt);
    try std.testing.expectEqual(lux.state.revision, rt.last_persisted_revision.get(key).?);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM samples WHERE observed_utc_ms = 1700000000010 AND int_value = 76;"));
}

test "a failed observation flush backs off without aborting ticks or blocking durable controls after recovery" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const lux = findRuntimeCapabilityByEndpoint(rt, "lux-1", .illuminance).?;
    const key = core.state.idKey(lux.id);
    try settleObservations(rt);
    const persisted = rt.last_persisted_revision.get(key).?;
    rt.storage.?.setInjectedFailure(.disk_full);
    _ = try rt.engine.observe(lux.id, .{ .integer = 77 }, .confirmed, stage3_utc_base + 10, .driver);
    try home.tick(rt, 10);
    try settleObservations(rt);
    try std.testing.expectEqual(@as(u64, 1), rt.observation_flush_failures);
    try std.testing.expectEqual(persisted, rt.last_persisted_revision.get(key).?);
    _ = try rt.engine.observe(lux.id, .{ .integer = 78 }, .confirmed, stage3_utc_base + 11, .driver);
    try home.tick(rt, 11);
    try std.testing.expectEqual(@as(u64, 1), rt.observation_flush_failures);
    const snapshot = try home.snapshot(rt);
    for (snapshot.observations) |observation| {
        if (!runtime.decodePublicId(observation.target).?.eql(lux.id)) continue;
        try std.testing.expectEqual(@as(i64, 78), observation.value.integer);
        break;
    } else return error.TestUnexpectedResult;
    const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
    const denied = try stage4Command(rt, "full-disk", power, .{ .boolean = true });
    try std.testing.expectEqual(core.Reason.persistence_failed, denied.reason);
    try std.testing.expect(!try simLampOn(std.testing.allocator, home.options.simulator_state_path.?));
    rt.storage.?.setInjectedFailure(.none);
    const result = try stage4Command(rt, "recovered", power, .{ .boolean = true });
    try std.testing.expectEqual(core.CommandStatus.confirmed, result.status);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM events WHERE kind = 'command_intent';"));
    try home.tick(rt, 6_000);
    try settleObservations(rt);
    try std.testing.expectEqual(lux.state.revision, rt.last_persisted_revision.get(key).?);
    try std.testing.expectEqual(@as(i64, 2), try dbCount(rt, "SELECT count(*) FROM samples WHERE (observed_utc_ms = 1700000000010 AND int_value = 77) OR (observed_utc_ms = 1700000000011 AND int_value = 78);"));
    try std.testing.expectEqual(@as(u64, 0), rt.observation_drops);
    try std.testing.expectEqual(@as(u64, 0), rt.observation_retry_at_ms);
}

test "idle ticks avoid inventory work and a due reconciliation does not rewrite unchanged descriptors" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.reconcile_interval_ms = 100;
    const rt = try home.start();
    defer rt.deinit();
    try settleObservations(rt);
    const before = rt.storage.?.stats().last_commit_seq;
    const revision = rt.replication.?.currentRevision();
    const observation_checks = rt.observation_checks;
    const replication_checks = rt.replication_checks;
    for (1..5) |i| try home.tick(rt, i);
    try std.testing.expectEqual(before, rt.storage.?.stats().last_commit_seq);
    try std.testing.expectEqual(revision, rt.replication.?.currentRevision());
    try std.testing.expectEqual(observation_checks, rt.observation_checks);
    try std.testing.expectEqual(replication_checks, rt.replication_checks);
    try home.tick(rt, 100);
    try settleObservations(rt);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM capabilities WHERE updated_utc_ms > 1700000000000;"));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM devices WHERE updated_utc_ms > 1700000000000;"));
    try std.testing.expect(rt.replication.?.currentRevision() > revision);
}

test "poll pacing respects monotonic timers, refresh, reconciliation, maintenance and the idle bound" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.tick_ms = 200;
    home.options.refresh_interval_ms = 61;
    home.options.reconcile_interval_ms = 90;
    home.options.history_summary_interval_ms = 40;
    const rt = try home.start();
    defer rt.deinit();
    try settleObservations(rt);
    try std.testing.expectEqual(@as(i32, 40), rt.nextPollTimeoutMs());
    _ = try rt.engine.timers.schedule(rt.clock_view, .{ .deadline_utc_ms = stage3_utc_base + 17 });
    try std.testing.expectEqual(@as(i32, 17), rt.nextPollTimeoutMs());
    try home.tick(rt, 16);
    try std.testing.expectEqual(@as(i32, 1), rt.nextPollTimeoutMs());
    try home.tick(rt, 17);
    try std.testing.expectEqual(@as(u64, 1), rt.engine.stats.timers_fired);
    rt.options.history_summary_interval_ms = 0;
    try std.testing.expectEqual(@as(i32, 44), rt.nextPollTimeoutMs());
    try home.tick(rt, 61);
    try std.testing.expectEqual(@as(i32, 29), rt.nextPollTimeoutMs());
    rt.options.refresh_interval_ms = 0;
    rt.options.reconcile_interval_ms = 0;
    try std.testing.expectEqual(@as(i32, 100), rt.nextPollTimeoutMs());
}

test "a climate command blocked behind an uncommitted outcome waits for a bounded poll instead of spinning" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const config = try stage4DaikinConfig("unit-living", "[{\"unit_id\":\"unit-living\",\"room\":\"Living room\",\"outdoor_group\":\"OUT-1\"},{\"unit_id\":\"unit-bed\",\"room\":\"Bedroom\",\"outdoor_group\":\"OUT-1\"}]");
    defer std.testing.allocator.free(config);
    try writeTestText(home.options.config_path.?, config);
    try writeTestText(home.options.simulator_state_path.?, stage4_daikin_runtime_state);
    const rt = try home.start();
    defer rt.deinit();
    const target = stage4Capability(rt, "unit-living", .target_temperature).?;
    const mode = stage4Capability(rt, "unit-living", .climate_mode).?;
    const deadline = rt.clock_view.mono_ms + 30_000;
    const owner = core.Actor.localOwner();
    const first = core.CommandRequest.absolute(owner, @splat(1), target.id, .{ .integer = 220 }, target.state.revision, deadline);
    const second = core.CommandRequest.absolute(owner, @splat(2), mode.id, .{ .symbol = "off" }, mode.state.revision, deadline);
    try std.testing.expectEqual(core.CommandStatus.accepted, (try rt.engine.submitCommand(first)).status);
    try std.testing.expectEqual(core.CommandStatus.accepted, (try rt.engine.submitCommand(second)).status);
    // Both intents are durable. Fail the first outcome after dispatch, so
    // the second target must stay queued behind the shared outdoor group.
    rt.storage.?.setInjectedFailure(.disk_full);
    defer rt.storage.?.setInjectedFailure(.none);
    var elapsed: u64 = 1;
    for (0..2) |_| {
        try home.tick(rt, elapsed);
        try std.testing.expectEqual(core.Reason.persistence_failed, rt.engine.getCommandOutcome(owner.principal, first.command_id).?.reason);
        try std.testing.expectEqual(core.CommandStatus.accepted, rt.engine.getCommandOutcome(owner.principal, second.command_id).?.status);
        try std.testing.expectEqual(@as(u64, 1), rt.engine.commands.stats.dispatched);
        const timeout = rt.nextPollTimeoutMs();
        try std.testing.expect(timeout > 0 and timeout <= rt.options.tick_ms);
        elapsed += @intCast(timeout);
    }
    rt.storage.?.setInjectedFailure(.none);
    try home.tick(rt, elapsed);
    try std.testing.expectEqual(core.CommandStatus.confirmed, rt.engine.getCommandOutcome(owner.principal, second.command_id).?.status);
    try std.testing.expectEqual(@as(u64, 2), rt.engine.commands.stats.dispatched);
}

fn startManualDaikin(home: *TestHome, rt: *runtime.Runtime) !ipc.SetupBody {
    const result = try home.admin(rt, .setup, .{ .action = "start", .integration = "daikin", .candidate_id = "manual" });
    try std.testing.expect(result == .setup and result.setup == .step and result.setup.step.step == .typed_form);
    return result.setup;
}

fn submitDaikinForm(home: *TestHome, rt: *runtime.Runtime, form: ipc.SetupBody, values: anytype) !ipc.SetupStep {
    const result = try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = form.step.setup_id,
        .step_token = form.step.step.typed_form.step_token,
        .input = .{ .type = "fields", .values = values },
    });
    return result.setup.step.step;
}

fn expectDaikinReadback(rt: *runtime.Runtime) !void {
    const measured = stage4Capability(rt, "unit-living", .temperature) orelse return error.TestUnexpectedResult;
    const target = stage4Capability(rt, "unit-living", .target_temperature) orelse return error.TestUnexpectedResult;
    const mode = stage4Capability(rt, "unit-living", .climate_mode) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(h.Quality.confirmed, measured.state.quality);
    try std.testing.expectEqual(@as(i64, 215), measured.state.reported.?.integer);
    try std.testing.expectEqual(@as(i64, 250), target.state.reported.?.integer);
    try std.testing.expectEqualStrings("off", mode.state.reported.?.symbol);
}

test "manual Daikin LAN validates the destination, persists the typed form without a secret and refreshes after restart" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    try writeTestText(home.options.simulator_state_path.?, stage4_daikin_runtime_state);
    const alloc = home.arena.allocator();
    const before = try readTestText(alloc, home.options.secret_store_path.?);
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const start = try startManualDaikin(&home, rt);
        const duplicate = try home.admin(rt, .setup, .{ .action = "start", .integration = "daikin", .candidate_id = "manual" });
        try std.testing.expectEqualStrings("invalid_request", duplicate.@"error".code);
        const denied = try submitDaikinForm(&home, rt, start, .{
            .device_id = "bad-id",
            .protocol = "local_lan",
            .host = "fe80::1%eth0",
            .port = "80",
            .model = "FTXM25R",
            .firmware = "1.2.3",
            .controller = "BRP069B41",
            .outdoor_group = "OUT-1",
            .room = "Living room",
            .enabled = true,
            .min_temperature = "160",
            .max_temperature = "240",
            .local_opt_in = true,
        });
        try std.testing.expectEqualStrings("Device endpoint is not allowed.", denied.recoverable_failure.message);
        try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
        const retry = (try home.admin(rt, .setup, .{
            .action = "advance",
            .setup_id = start.step.setup_id,
            .step_token = denied.recoverable_failure.step_token,
            .input = .{ .type = "retry" },
        })).setup;
        const completed = try submitDaikinForm(&home, rt, retry, .{
            .device_id = "unit-living",
            .protocol = "local_lan",
            .host = "192.0.2.20",
            .model = "FTXM25R",
            .firmware = "1.2.3",
            .controller = "BRP069B41",
            .outdoor_group = "OUT-1",
            .room = "Living room",
            .enabled = true,
            .min_temperature = "160",
            .max_temperature = "240",
            .group_members = "unit-living:Living room;unit-bed:Bedroom",
            .local_opt_in = true,
            .cloud_consent = false,
        });
        try std.testing.expect(runtime.decodePublicId(completed.completion.instance_id).?.eql(core.state.instanceId("daikin", "unit-living")));
        const config_json = (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration='daikin' AND secret_ref IS NULL;")).?;
        const config = (try std.json.parseFromSliceLeaky(std.json.Value, alloc, config_json, .{})).object;
        try std.testing.expectEqualStrings("192.0.2.20", config.get("endpoint").?.string);
        try std.testing.expectEqual(@as(i64, 80), config.get("port").?.integer);
        try std.testing.expect(config.get("secret_key") == null and config.get("secret_scope") == null);
        const settings = config.get("settings").?.object;
        try std.testing.expectEqual(@as(i64, 240), settings.get("max_temperature").?.integer);
        try std.testing.expectEqualStrings("unit-bed", settings.get("group_members").?.array.items[1].object.get("unit_id").?.string);
        try std.testing.expectEqualStrings(before, try readTestText(alloc, home.options.secret_store_path.?));
        try expectDaikinReadback(rt);
    }
    const restored = try home.start();
    defer restored.deinit();
    try expectDaikinReadback(restored);
}

test "manual ONECTA requires consent and stores the token only under the instance's scoped reference" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    try writeTestText(home.options.simulator_state_path.?, stage4_daikin_runtime_state);
    const alloc = home.arena.allocator();
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        var form = try startManualDaikin(&home, rt);
        const completed = for ([_]bool{ false, true }) |consent| {
            const result = try submitDaikinForm(&home, rt, form, .{
                .device_id = "unit-living",
                .protocol = "onecta_cloud",
                .cloud_account = "onecta-account-1",
                .model = "FTXM25R",
                .firmware = "1.2.3",
                .controller = "BRP069B41",
                .outdoor_group = "OUT-1",
                .room = "Living room",
                .enabled = true,
                .min_temperature = "160",
                .max_temperature = "240",
                .onecta_token = "fixture-onecta-token",
                .cloud_consent = consent,
            });
            if (consent) break result;
            try std.testing.expect(result.recoverable_failure.retryable);
            try std.testing.expect(std.mem.find(u8, try readTestText(alloc, home.options.secret_store_path.?), "fixture-onecta-token") == null);
            form = (try home.admin(rt, .setup, .{
                .action = "advance",
                .setup_id = form.step.setup_id,
                .step_token = result.recoverable_failure.step_token,
                .input = .{ .type = "retry" },
            })).setup;
        } else unreachable;
        const expected_ref = try std.fmt.allocPrint(alloc, "daikin:onecta_token-{s}", .{completed.completion.instance_id[0..8]});
        try std.testing.expectEqualStrings(expected_ref, (try dbTextAlloc(rt, alloc, "SELECT secret_ref FROM instances WHERE integration='daikin';")).?);
        const config_json = (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration='daikin';")).?;
        try std.testing.expect(std.mem.find(u8, config_json, "fixture-onecta-token") == null);
        const config = (try std.json.parseFromSliceLeaky(std.json.Value, alloc, config_json, .{})).object;
        try std.testing.expectEqualStrings("onecta-account-1", config.get("endpoint").?.string);
        try std.testing.expect(config.get("port") == null);
        try std.testing.expectEqualStrings("onecta_cloud", config.get("settings").?.object.get("protocol").?.string);
        const secrets = try std.json.parseFromSliceLeaky(std.json.Value, alloc, try readTestText(alloc, home.options.secret_store_path.?), .{});
        try std.testing.expectEqualStrings("fixture-onecta-token", secrets.object.get(expected_ref).?.string);
        try expectDaikinReadback(rt);
    }
    const restored = try home.start();
    defer restored.deinit();
    try expectDaikinReadback(restored);
}

test "Hue pairing requires the selected bridge identity and persists the issued application key without replacing another key" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const alloc = home.arena.allocator();
    const bridge_id = "001788fffe123456";
    const original_file = try home.tmp.dir.statFile(std.testing.io, "credentials", .{});
    for ([_][]const u8{ "001788fffe654321", bridge_id }, 0..) |identity, i| {
        _ = try rt.discovery_engine.onAdvertisement(.{
            .transport = .mdns,
            .interface = "eth0",
            .service_type = "_hue._tcp.local.",
            .instance_name = "Hue bridge",
            .addresses = &.{"192.0.2.10"},
            .port = 443,
            .attributes = try std.fmt.allocPrint(alloc, "bridgeid={s}", .{identity}),
            .expires_mono_ms = 60_000,
        });
        const candidates = (try home.admin(rt, .discovery, .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) })).discovery.candidates.candidates;
        const candidate = for (candidates) |item| {
            if (item.attributes.len == 1 and std.mem.eql(u8, item.attributes[0].value, identity)) break item;
        } else return error.TestUnexpectedResult;
        const start = (try home.admin(rt, .setup, .{ .action = "start", .integration = "hue", .candidate_id = candidate.id })).setup.step;
        const result = (try home.admin(rt, .setup, .{
            .action = "advance",
            .setup_id = start.setup_id,
            .step_token = start.step.physical_button.step_token,
            .input = .{ .type = "confirmation", .confirmed = true },
        })).setup.step.step;
        if (i == 0) {
            try std.testing.expect(result.recoverable_failure.retryable);
            try std.testing.expect(!std.mem.eql(u8, start.step.physical_button.step_token, result.recoverable_failure.step_token));
            try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
            _ = try home.admin(rt, .setup, .{ .action = "cancel", .setup_id = start.setup_id });
            continue;
        }
        const expected_ref = try std.fmt.allocPrint(alloc, "hue:clip_v2-{s}", .{result.completion.instance_id[0..8]});
        try std.testing.expectEqualStrings(expected_ref, (try dbTextAlloc(rt, alloc, "SELECT secret_ref FROM instances WHERE integration='hue';")).?);
        const secrets = try std.json.parseFromSliceLeaky(std.json.Value, alloc, try readTestText(alloc, home.options.secret_store_path.?), .{});
        try std.testing.expectEqualStrings("retained-fixture-secret", secrets.object.get("hue:clip_v2").?.string);
        try std.testing.expectEqualStrings("simulated-hue-application-key-001788fffe123456", secrets.object.get(expected_ref).?.string);
        const replacement = try home.tmp.dir.statFile(std.testing.io, "credentials", .{});
        try std.testing.expect(original_file.inode != replacement.inode);
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), replacement.permissions.toMode() & 0o777);
        const light = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power) orelse return error.TestUnexpectedResult;
        try std.testing.expect(light.state.quality == .confirmed and !light.state.reported.?.boolean);
    }
}

test "production runtime can start a multicast scan on an explicitly selected loopback interface" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    home.options.simulator_enabled = false;
    home.options.simulator_state_path = null;
    home.options.interfaces = &.{"lo"};
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const scan = try home.admin(rt, .discovery, .{ .action = "scan" });
    try std.testing.expect(scan.discovery == .scan_started);
    try std.testing.expectEqual(@as(usize, 1), rt.discovery_mdns.count);
    try std.testing.expectEqual(@as(u64, 0), rt.discovery_engine.stats.backend_errors);
}

test "Hue setup skips a blocked link-local address and persists only the reachable attested address" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const Peer = struct {
        const ula = "fdbb:c479:da2b:4da6:eeb5:faff:fea3:102f";
        base: h.Transport,
        probes: usize = 0,
        posts: usize = 0,

        fn send(ptr: *anyopaque, req: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const peer = req.tls_peer orelse return error.Unauthorized;
            if (std.mem.eql(u8, req.key, "GET /api/config")) {
                self.probes += 1;
                if (std.mem.eql(u8, peer.endpoint, "192.0.2.10")) return error.Timeout;
            }
            if (!std.mem.eql(u8, peer.endpoint, ula)) return error.InvalidConfig;
            if (std.mem.eql(u8, req.key, "POST /api")) self.posts += 1;
            try self.base.send(req, response);
        }
    };
    var peer = Peer{ .base = rt.transport };
    rt.transport = .{ .ptr = &peer, .send_fn = Peer.send };
    const ad = h.Advertisement{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_hue._tcp.local.",
        .instance_name = "Hue bridge",
        .addresses = &.{ "169.254.10.59", Peer.ula, "192.0.2.10" },
        .port = 443,
        .attributes = "bridgeid=001788fffe123456;modelid=BSB002",
        .expires_mono_ms = 60_000,
    };
    _ = try rt.discovery_engine.onAdvertisement(ad);
    const candidates = (try home.admin(rt, .discovery, .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) })).discovery.candidates.candidates;
    const start = (try home.admin(rt, .setup, .{ .action = "start", .integration = "hue", .candidate_id = candidates[0].id })).setup.step;
    const result = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = start.setup_id,
        .step_token = start.step.physical_button.step_token,
        .input = .{ .type = "confirmation", .confirmed = true },
    })).setup.step.step;
    try std.testing.expect(result == .completion);
    try std.testing.expectEqual(@as(usize, 2), peer.probes);
    try std.testing.expectEqual(@as(usize, 1), peer.posts);
    try std.testing.expectEqualStrings(Peer.ula, try home.endpoint(rt));
    _ = try rt.discovery_engine.onAdvertisement(ad);
    var snapshot = try rt.discovery_engine.snapshot(std.testing.allocator);
    defer snapshot.deinit();
    try std.testing.expect(snapshot.items[0].identity_verified and !snapshot.items[0].endpoint_verification_required);
    try std.testing.expectEqual(@as(usize, 1), snapshot.items[0].advertisement.addresses.len);
    try std.testing.expectEqualStrings(Peer.ula, snapshot.items[0].advertisement.addresses[0]);
}

test "Somfy setup does not disclose or persist a developer token for a mismatching gateway" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    try writeTestText(home.options.simulator_state_path.?, stage4_somfy_runtime_state);
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const Watch = struct {
        base: h.Transport,
        disclosed: bool = false,
        fn send(ptr: *anyopaque, req: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (req.headers.len != 0) self.disclosed = true;
            return self.base.send(req, response);
        }
    };
    var watch = Watch{ .base = rt.transport };
    rt.transport = .{ .ptr = &watch, .send_fn = Watch.send };
    _ = try rt.discovery_engine.onAdvertisement(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_kizboxdev._tcp.local.",
        .instance_name = "Wrong gateway",
        .addresses = &.{"192.0.2.20"},
        .port = 8443,
        .attributes = "gatewayid=tahoma-fixture-999;model=TaHomaSwitch;dm=1",
        .expires_mono_ms = 60_000,
    });
    const candidates = (try home.admin(rt, .discovery, .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) })).discovery.candidates.candidates;
    const start = (try home.admin(rt, .setup, .{ .action = "start", .integration = "somfy", .candidate_id = candidates[0].id })).setup.step;
    const token = "tahoma-dev-token-fixture-01";
    const failed = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = start.setup_id,
        .step_token = start.step.typed_form.step_token,
        .input = .{ .type = "fields", .values = .{ .developer_token = token } },
    })).setup.step.step;
    try std.testing.expect(failed.recoverable_failure.retryable);
    try std.testing.expect(!watch.disclosed);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
    try std.testing.expect(std.mem.find(u8, try readTestText(home.arena.allocator(), home.options.secret_store_path.?), token) == null);
}

const shelly_test_id = "shellyproem50-001122334455";
const shelly_test_model = "SPEM-002CEBEU50";
const shelly_initial_status =
    \\{"em1:0":{"act_power":-123.6},"em1:1":{"act_power":342.4},"em1data:0":{"total_act_energy":1000.4,"total_act_ret_energy":250.6},"em1data:1":{"total_act_energy":2000.6,"total_act_ret_energy":0.4}}
;
const shelly_refreshed_status =
    \\{"em1:0":{"act_power":-456.2},"em1:1":{"act_power":-12.4},"em1data:0":{"total_act_energy":1010.7,"total_act_ret_energy":400.8},"em1data:1":{"total_act_energy":2005.2,"total_act_ret_energy":95.6}}
;

const ShellyFakeTransport = struct {
    expected_endpoint: []const u8,
    info_id: []const u8 = shelly_test_id,
    info_app: []const u8 = "ProEM",
    info_model: []const u8 = shelly_test_model,
    info_gen: u8 = 2,
    auth_en: bool = false,
    refreshed: bool = false,
    info_requests: usize = 0,
    status_requests: usize = 0,
    tls_requests: usize = 0,
    header_requests: usize = 0,
    missing_peer: usize = 0,
    wrong_endpoint: usize = 0,
    wrong_port: usize = 0,
    unexpected_requests: usize = 0,
    response_buffer: [2048]u8 = undefined,

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *ShellyFakeTransport = @ptrCast(@alignCast(ptr));
        if (request.tls_peer != null) {
            self.tls_requests += 1;
            return error.InvalidConfig;
        }
        const peer = request.http_peer orelse {
            self.missing_peer += 1;
            return error.InvalidConfig;
        };
        if (!std.mem.eql(u8, peer.endpoint, self.expected_endpoint)) {
            self.wrong_endpoint += 1;
            return error.Unauthorized;
        }
        if (peer.port != 80) {
            self.wrong_port += 1;
            return error.InvalidConfig;
        }
        if (request.headers.len != 0) {
            self.header_requests += 1;
            return error.InvalidConfig;
        }
        if (std.mem.eql(u8, request.key, "GET /rpc/Shelly.GetDeviceInfo")) {
            self.info_requests += 1;
            const body = std.fmt.bufPrint(
                &self.response_buffer,
                "{{\"id\":\"{s}\",\"app\":\"{s}\",\"model\":\"{s}\",\"gen\":{d},\"auth_en\":{}}}",
                .{ self.info_id, self.info_app, self.info_model, self.info_gen, self.auth_en },
            ) catch return error.InvalidConfig;
            response.* = .{ .status = 200, .body = body };
            return;
        }
        if (std.mem.eql(u8, request.key, "GET /rpc/Shelly.GetStatus")) {
            self.status_requests += 1;
            const body: []const u8 = if (self.refreshed) shelly_refreshed_status else shelly_initial_status;
            response.* = .{ .status = 200, .body = body };
            return;
        }
        self.unexpected_requests += 1;
        return error.InvalidConfig;
    }

    fn expectClean(self: *const ShellyFakeTransport) !void {
        try std.testing.expectEqual(@as(usize, 0), self.tls_requests);
        try std.testing.expectEqual(@as(usize, 0), self.header_requests);
        try std.testing.expectEqual(@as(usize, 0), self.missing_peer);
        try std.testing.expectEqual(@as(usize, 0), self.wrong_endpoint);
        try std.testing.expectEqual(@as(usize, 0), self.wrong_port);
        try std.testing.expectEqual(@as(usize, 0), self.unexpected_requests);
        try std.testing.expect(self.info_requests > 0);
        try std.testing.expect(self.status_requests > 0);
    }
};

fn startShellyManual(home: *TestHome, rt: *runtime.Runtime) !ipc.SetupBody {
    const result = try home.admin(rt, .setup, .{ .action = "start", .integration = "shelly", .candidate_id = "manual" });
    try std.testing.expect(result == .setup and result.setup == .step and result.setup.step.step == .typed_form);
    return result.setup;
}

fn submitShellyFields(home: *TestHome, rt: *runtime.Runtime, form: ipc.SetupBody, values: anytype) !ipc.SetupStep {
    const result = try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = form.step.setup_id,
        .step_token = form.step.step.typed_form.step_token,
        .input = .{ .type = "fields", .values = values },
    });
    return result.setup.step.step;
}

fn retryShellyForm(home: *TestHome, rt: *runtime.Runtime, setup_id: []const u8, token: []const u8) !ipc.SetupBody {
    const result = try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = setup_id,
        .step_token = token,
        .input = .{ .type = "retry" },
    });
    try std.testing.expect(result == .setup and result.setup == .step and result.setup.step.step == .typed_form);
    return result.setup;
}

fn shellyReportedInt(capability: *const core.state.Capability) !i64 {
    const reported = capability.state.reported orelse return error.TestUnexpectedResult;
    return switch (reported) {
        .integer => |value| value,
        else => error.TestUnexpectedResult,
    };
}

fn shellyCapability(rt: *runtime_release.Runtime, instance_id: h.PublicId, channel: []const u8, kind: h.Kind) !*core.state.Capability {
    const device_id = core.state.deviceId(instance_id, channel);
    const capability_id = rt.engine.state.capabilityIdFor(device_id, channel, kind) orelse return error.TestUnexpectedResult;
    return rt.engine.state.capabilityById(capability_id) orelse error.TestUnexpectedResult;
}

const ShellyExpectedValues = struct {
    power_0: i64,
    power_1: i64,
    energy_0: i64,
    returned_0: i64,
    energy_1: i64,
    returned_1: i64,
};

fn expectShellyValues(rt: *runtime_release.Runtime, instance_id: h.PublicId, expected: ShellyExpectedValues) !void {
    try std.testing.expectEqual(expected.power_0, try shellyReportedInt(try shellyCapability(rt, instance_id, "em1:0", .power_flow)));
    try std.testing.expectEqual(expected.power_1, try shellyReportedInt(try shellyCapability(rt, instance_id, "em1:1", .power_flow)));
    try std.testing.expectEqual(expected.energy_0, try shellyReportedInt(try shellyCapability(rt, instance_id, "em1:0", .energy)));
    try std.testing.expectEqual(expected.returned_0, try shellyReportedInt(try shellyCapability(rt, instance_id, "em1:0", .energy_returned)));
    try std.testing.expectEqual(expected.energy_1, try shellyReportedInt(try shellyCapability(rt, instance_id, "em1:1", .energy)));
    try std.testing.expectEqual(expected.returned_1, try shellyReportedInt(try shellyCapability(rt, instance_id, "em1:1", .energy_returned)));
}

test "runtime default port helper covers plain HTTP entrypoints" {
    try std.testing.expectEqual(@as(u16, 80), runtime.integrationDefaultPort("shelly"));
    try std.testing.expectEqual(@as(u16, 80), runtime.integrationDefaultPort("daikin"));
    try std.testing.expectEqual(@as(u16, 8443), runtime.integrationDefaultPort("somfy"));
    try std.testing.expectEqual(@as(u16, 443), runtime.integrationDefaultPort("hue"));
    try std.testing.expectEqual(@as(u16, 443), runtime.integrationDefaultPort("battery"));
}

test "manual Shelly setup requires opt-in probes plain HTTP port 80 and refreshes signed energy" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    home.options.refresh_interval_ms = 1_000;
    const alloc = home.arena.allocator();
    const secrets_before = try readTestText(alloc, home.options.secret_store_path.?);
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        var fake = ShellyFakeTransport{ .expected_endpoint = "192.0.2.30" };
        rt.transport = .{ .ptr = &fake, .send_fn = ShellyFakeTransport.send };

        const start = try startShellyManual(&home, rt);
        var saw_host = false;
        var saw_port = false;
        var saw_opt_in = false;
        for (start.step.step.typed_form.fields) |field| {
            if (std.mem.eql(u8, field.name, "host")) {
                saw_host = true;
                try std.testing.expectEqual(ipc.FieldKind.host, field.kind);
            } else if (std.mem.eql(u8, field.name, "port")) {
                saw_port = true;
                try std.testing.expectEqual(ipc.FieldKind.text, field.kind);
            } else if (std.mem.eql(u8, field.name, "local_opt_in")) {
                saw_opt_in = true;
                try std.testing.expectEqual(ipc.FieldKind.boolean, field.kind);
            }
        }
        try std.testing.expect(saw_host and saw_port and saw_opt_in);

        const missing = try submitShellyFields(&home, rt, start, .{ .host = "192.0.2.30", .port = "80" });
        try std.testing.expect(missing == .recoverable_failure);
        try std.testing.expect(missing.recoverable_failure.retryable);
        try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));

        const retry = try retryShellyForm(&home, rt, start.step.setup_id, missing.recoverable_failure.step_token);
        const completed = try submitShellyFields(&home, rt, retry, .{
            .host = "192.0.2.30",
            .port = "80",
            .local_opt_in = true,
        });
        try std.testing.expect(completed == .completion);
        try std.testing.expect(runtime.decodePublicId(completed.completion.instance_id).?.eql(core.state.instanceId("shelly", shelly_test_id)));
        try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM instances WHERE integration='shelly';"));
        try std.testing.expectEqualStrings(secrets_before, try readTestText(alloc, home.options.secret_store_path.?));

        const config_json = (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration='shelly';")).?;
        const config = (try std.json.parseFromSliceLeaky(std.json.Value, alloc, config_json, .{})).object;
        try std.testing.expectEqualStrings("shelly", config.get("integration").?.string);
        try std.testing.expectEqualStrings(shelly_test_id, config.get("external_id").?.string);
        try std.testing.expectEqualStrings("192.0.2.30", config.get("endpoint").?.string);
        try std.testing.expectEqual(@as(i64, 80), config.get("port").?.integer);
        try std.testing.expect(config.get("secret_key") == null and config.get("secret_scope") == null);
        const settings = config.get("settings").?.object;
        try std.testing.expect(settings.get("local_opt_in").?.bool);
        try std.testing.expectEqualStrings("ProEM", settings.get("app").?.string);
        try std.testing.expectEqualStrings(shelly_test_model, settings.get("model").?.string);

        const instance_id = core.state.instanceId("shelly", shelly_test_id);
        try std.testing.expect(rt.engine.state.instanceById(instance_id) != null);
        var device_count: usize = 0;
        for (rt.engine.state.devices.items) |*device| {
            if (!device.tombstoned and device.instance_id.eql(instance_id)) device_count += 1;
        }
        try std.testing.expectEqual(@as(usize, 2), device_count);
        for ([_][]const u8{ "em1:0", "em1:1" }) |channel| {
            const device_id = core.state.deviceId(instance_id, channel);
            const device = rt.engine.state.deviceById(device_id) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings(channel, device.external_id);
            for ([_]h.Kind{ .power_flow, .energy, .energy_returned }) |kind| {
                const capability = try shellyCapability(rt, instance_id, channel, kind);
                try std.testing.expectEqualStrings(channel, capability.endpoint);
                try std.testing.expectEqualStrings(channel, capability.external_device);
                try std.testing.expect(!capability.tombstoned);
                try std.testing.expect(std.meta.eql(h.descriptor(kind), capability.descriptor));
            }
        }
        try expectShellyValues(rt, instance_id, .{
            .power_0 = -124,
            .power_1 = 342,
            .energy_0 = 1000,
            .returned_0 = 251,
            .energy_1 = 2001,
            .returned_1 = 0,
        });
        try std.testing.expectEqual(h.Quality.confirmed, (try shellyCapability(rt, instance_id, "em1:0", .power_flow)).state.quality);

        fake.refreshed = true;
        const status_before = fake.status_requests;
        try home.tick(rt, 1_000);
        try std.testing.expect(fake.status_requests > status_before);
        try expectShellyValues(rt, instance_id, .{
            .power_0 = -456,
            .power_1 = -12,
            .energy_0 = 1011,
            .returned_0 = 401,
            .energy_1 = 2005,
            .returned_1 = 96,
        });
        try fake.expectClean();
    }
}

test "discovered Shelly setup verifies device identity over plain HTTP" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const alloc = home.arena.allocator();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    var fake = ShellyFakeTransport{ .expected_endpoint = "192.0.2.40" };
    rt.transport = .{ .ptr = &fake, .send_fn = ShellyFakeTransport.send };

    const ingested = try rt.discovery_engine.onAdvertisement(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_shelly._tcp.local.",
        .instance_name = shelly_test_id,
        .addresses = &.{"192.0.2.40"},
        .port = 80,
        .attributes = "gen=2;app=ProEM",
        .expires_mono_ms = 60_000,
    });
    try std.testing.expectEqual(@as(usize, 1), ingested.matches);
    const candidates = (try home.admin(rt, .discovery, .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) })).discovery.candidates.candidates;
    const candidate = for (candidates) |item| {
        if (std.mem.eql(u8, item.integration, "shelly") and std.mem.startsWith(u8, item.instance_name, shelly_test_id)) break item;
    } else return error.TestUnexpectedResult;
    const start_body = (try home.admin(rt, .setup, .{ .action = "start", .integration = "shelly", .candidate_id = candidate.id })).setup;
    try std.testing.expect(start_body == .step and start_body.step.step == .typed_form);
    var saw_opt_in = false;
    for (start_body.step.step.typed_form.fields) |field| {
        try std.testing.expect(!std.mem.eql(u8, field.name, "host") and !std.mem.eql(u8, field.name, "port"));
        if (std.mem.eql(u8, field.name, "local_opt_in")) {
            saw_opt_in = true;
            try std.testing.expectEqual(ipc.FieldKind.boolean, field.kind);
        }
    }
    try std.testing.expect(saw_opt_in);

    const completed = try submitShellyFields(&home, rt, start_body, .{ .local_opt_in = true });
    try std.testing.expect(completed == .completion);
    try std.testing.expect(runtime.decodePublicId(completed.completion.instance_id).?.eql(core.state.instanceId("shelly", shelly_test_id)));
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM instances WHERE integration='shelly';"));

    const config_json = (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration='shelly';")).?;
    const config = (try std.json.parseFromSliceLeaky(std.json.Value, alloc, config_json, .{})).object;
    try std.testing.expectEqualStrings(shelly_test_id, config.get("external_id").?.string);
    try std.testing.expectEqualStrings("192.0.2.40", config.get("endpoint").?.string);
    try std.testing.expectEqual(@as(i64, 80), config.get("port").?.integer);
    try std.testing.expect(config.get("secret_key") == null and config.get("secret_scope") == null);
    const settings = config.get("settings").?.object;
    try std.testing.expect(settings.get("local_opt_in").?.bool);
    try std.testing.expectEqualStrings("ProEM", settings.get("app").?.string);
    try std.testing.expectEqualStrings(shelly_test_model, settings.get("model").?.string);

    const instance_id = core.state.instanceId("shelly", shelly_test_id);
    try std.testing.expect(rt.engine.state.instanceById(instance_id) != null);
    try std.testing.expect(rt.engine.state.deviceById(core.state.deviceId(instance_id, "em1:0")) != null);
    try std.testing.expect(rt.engine.state.deviceById(core.state.deviceId(instance_id, "em1:1")) != null);
    try fake.expectClean();
}

test "discovered Shelly setup rejects mismatched device info identity" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    var fake = ShellyFakeTransport{
        .expected_endpoint = "192.0.2.41",
        .info_id = "shellyproem50-001122334466",
    };
    rt.transport = .{ .ptr = &fake, .send_fn = ShellyFakeTransport.send };

    const ingested = try rt.discovery_engine.onAdvertisement(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_shelly._tcp.local.",
        .instance_name = shelly_test_id,
        .addresses = &.{"192.0.2.41"},
        .port = 80,
        .attributes = "gen=2;app=ProEM",
        .expires_mono_ms = 60_000,
    });
    try std.testing.expectEqual(@as(usize, 1), ingested.matches);
    const candidates = (try home.admin(rt, .discovery, .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) })).discovery.candidates.candidates;
    const candidate = for (candidates) |item| {
        if (std.mem.eql(u8, item.integration, "shelly") and std.mem.startsWith(u8, item.instance_name, shelly_test_id)) break item;
    } else return error.TestUnexpectedResult;
    const start_body = (try home.admin(rt, .setup, .{ .action = "start", .integration = "shelly", .candidate_id = candidate.id })).setup;
    try std.testing.expect(start_body == .step);
    var outcome: ipc.SetupStep = start_body.step.step;
    if (outcome == .typed_form) {
        outcome = try submitShellyFields(&home, rt, start_body, .{ .local_opt_in = true });
    }
    try std.testing.expect(outcome == .recoverable_failure);
    try std.testing.expect(outcome.recoverable_failure.retryable);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
    try std.testing.expect(fake.info_requests > 0);
    try std.testing.expectEqual(@as(usize, 0), fake.unexpected_requests);
    try std.testing.expectEqual(@as(usize, 0), fake.tls_requests);
    try std.testing.expectEqual(@as(usize, 0), fake.header_requests);
    try std.testing.expectEqual(@as(usize, 0), fake.missing_peer);
    try std.testing.expectEqual(@as(usize, 0), fake.wrong_endpoint);
    try std.testing.expectEqual(@as(usize, 0), fake.wrong_port);
}

test "manual Shelly setup rejects invalid host and non-HTTP port" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    var fake = ShellyFakeTransport{ .expected_endpoint = "192.0.2.30" };
    rt.transport = .{ .ptr = &fake, .send_fn = ShellyFakeTransport.send };

    const start = try startShellyManual(&home, rt);
    const bad_host = try submitShellyFields(&home, rt, start, .{
        .host = "http://192.0.2.30",
        .port = "80",
        .local_opt_in = true,
    });
    try std.testing.expect(bad_host == .recoverable_failure);
    try std.testing.expect(bad_host.recoverable_failure.retryable);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));

    const retry = try retryShellyForm(&home, rt, start.step.setup_id, bad_host.recoverable_failure.step_token);
    const bad_port = try submitShellyFields(&home, rt, retry, .{
        .host = "192.0.2.30",
        .port = "443",
        .local_opt_in = true,
    });
    try std.testing.expect(bad_port == .recoverable_failure);
    try std.testing.expect(bad_port.recoverable_failure.retryable);
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
    try std.testing.expectEqual(@as(usize, 0), fake.info_requests);
    try std.testing.expectEqual(@as(usize, 0), fake.status_requests);
    try std.testing.expectEqual(@as(usize, 0), fake.unexpected_requests);
    try std.testing.expectEqual(@as(usize, 0), fake.tls_requests);
    try std.testing.expectEqual(@as(usize, 0), fake.header_requests);
    try std.testing.expectEqual(@as(usize, 0), fake.missing_peer);
    try std.testing.expectEqual(@as(usize, 0), fake.wrong_endpoint);
    try std.testing.expectEqual(@as(usize, 0), fake.wrong_port);
}

// Keep this owner socket open across simulated time and real IPC polls,
// unlike TestHome.admin which exchanges exactly one synchronous frame.
const SetupClient = struct {
    const linux = std.os.linux;
    stream: std.Io.net.Stream,

    fn open(home: *TestHome) !SetupClient {
        const path = try std.fs.path.join(home.arena.allocator(), &.{ home.options.socket_dir, "local.sock" });
        const address = try std.Io.net.UnixAddress.init(path);
        return .{ .stream = try address.connect(std.testing.io) };
    }

    fn close(self: SetupClient) void {
        self.stream.close(std.testing.io);
    }

    fn submit(self: SetupClient, home: *TestHome, rt: *runtime.Runtime, body: anytype) !void {
        const json = try std.json.Stringify.valueAlloc(home.arena.allocator(), .{
            .v = 1,
            .kind = "setup",
            .request_id = "async-approval",
            .body = body,
            .traceparent = "00-55555555555555555555555555555555-1234567890abcdef-01",
        }, .{});
        var prefix: [4]u8 = undefined;
        std.mem.writeInt(u32, &prefix, @intCast(json.len), .big);
        try DeviceTransportServer.writeAll(self.stream.socket.handle, &prefix);
        try DeviceTransportServer.writeAll(self.stream.socket.handle, json);
        _ = try rt.server.?.poll(50);
    }

    fn readable(self: SetupClient) bool {
        var fds = [_]linux.pollfd{.{ .fd = self.stream.socket.handle, .events = linux.POLL.IN, .revents = 0 }};
        return linux.poll(&fds, 1, 0) != 0;
    }

    fn receive(self: SetupClient, home: *TestHome) !ipc.SetupStep {
        try std.testing.expect(self.readable());
        var prefix: [4]u8 = undefined;
        try DeviceTransportServer.readAll(self.stream.socket.handle, &prefix);
        const len = std.mem.readInt(u32, &prefix, .big);
        if (len == 0 or len > ipc.max_frame_bytes) return error.InvalidFrame;
        const alloc = home.arena.allocator();
        const bytes = try alloc.alloc(u8, len);
        try DeviceTransportServer.readAll(self.stream.socket.handle, bytes);
        const reply = try ipc.parseEnvelope(alloc, bytes);
        try std.testing.expectEqualStrings("async-approval", reply.request_id);
        try std.testing.expectEqual(@as([16]u8, @splat(0x55)), reply.trace_context.?.trace_id);
        return reply.body.setup.step.step;
    }
};

test "BLE approval waits across ticks for ServicesResolved and rolls back on timeout or IPC slot reuse" {
    const Scenario = enum { resolved, timeout, disconnected, cancelled };
    for ([_]Scenario{ .resolved, .timeout, .disconnected, .cancelled }) |scenario| {
        var home = TestHome.init();
        defer home.deinit();
        try home.prepare();
        try writeTestText(home.options.config_path.?, "[]");
        const fx = ble_fx.Fixtures;
        try home.bluez.addAdapter(fx.adapter_path, true, false);
        try home.bluez.addBatteryPeripheral(fx.device_path_a, fx.address_a, fx.service_path_a, fx.characteristic_path_a, false, false, false);
        try std.testing.expect(try home.bluez.putProperty(fx.characteristic_path_a, "org.bluez.GattCharacteristic1", "Flags", .{
            .string_array = &.{ "secure-read", "encrypt-authenticated-notify" },
        }));
        home.bluez.connect_services_resolved = false;
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const candidate = rt.ble_candidates.items[0];
        const step = (try home.admin(rt, .setup, .{ .action = "start", .integration = "battery", .candidate_id = candidate.candidate_id })).setup.step;
        _ = try rt.server.?.poll(0);
        var client = try SetupClient.open(&home);
        var open = true;
        defer if (open) client.close();
        try client.submit(&home, rt, .{
            .action = "advance",
            .setup_id = step.setup_id,
            .step_token = step.step.information.step_token,
            .input = .{ .type = "confirmation", .confirmed = true },
        });
        const host = rt.ble_host.?;
        const initial = host.enrollmentView(fx.device_path_a).?;
        try std.testing.expectEqual(ble_host.EndpointState.connecting, initial.state);
        const timeout = initial.connect_deadline_mono_ms - rt.clock_view.mono_ms;
        try home.tick(rt, 10);
        try home.tick(rt, 100);
        try std.testing.expect(!client.readable());
        try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Pair"));
        try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("StartNotify"));
        try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
        switch (scenario) {
            .resolved => {
                // Another owner's request can complete before this one.
                const other = try home.admin(rt, .discovery, .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) });
                try std.testing.expect(other == .discovery);
                try home.bluez.emitServicesResolved(fx.device_path_a, true);
                try home.tick(rt, 500);
                const result = try client.receive(&home);
                try std.testing.expect(result == .completion);
                try std.testing.expectEqual(@as(usize, 1), home.bluez.countCalls("Pair"));
                try std.testing.expectEqual(@as(usize, 1), home.bluez.countCalls("StartNotify"));
                try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM instances;"));
                continue;
            },
            .timeout => {
                try home.tick(rt, timeout + 1);
                const result = try client.receive(&home);
                try std.testing.expect(result.recoverable_failure.retryable);
                try std.testing.expect(!std.mem.eql(u8, step.step.information.step_token, result.recoverable_failure.step_token));
            },
            .disconnected => {
                const slot = rt.setup_sessions.items[0].ble_wait.?.reply.conn_index;
                client.close();
                open = false;
                _ = try rt.server.?.poll(50);
                try std.testing.expect(!rt.server.?.connectionOpen(slot));
                client = try SetupClient.open(&home);
                open = true;
                _ = try rt.server.?.poll(50);
                try std.testing.expect(rt.server.?.connectionOpen(slot));
                const stale = &rt.setup_sessions.items[0].ble_wait.?.reply;
                try std.testing.expectError(error.Disconnected, stale.sendJsonBody(.setup, "{}"));
                try home.bluez.emitServicesResolved(fx.device_path_a, true);
                try home.tick(rt, 500);
                try std.testing.expect(!client.readable());
            },
            .cancelled => {
                _ = try home.admin(rt, .setup, .{ .action = "cancel", .setup_id = step.setup_id });
                try std.testing.expect(!(try client.receive(&home)).recoverable_failure.retryable);
            },
        }
        try home.bluez.emitServicesResolved(fx.device_path_a, true);
        try home.tick(rt, timeout + 2);
        try std.testing.expectEqual(@as(usize, 0), host.trackedEnrollmentCount());
        try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Pair"));
        try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("StartNotify"));
        try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
        const secrets = try readTestText(home.arena.allocator(), home.options.secret_store_path.?);
        try std.testing.expect(std.mem.find(u8, secrets, "battery:") == null);
    }
}

test "BLE approval after the original advertisement expires requires a live refresh" {
    for ([_]bool{ false, true }) |refresh| {
        var home = TestHome.init();
        defer home.deinit();
        try home.prepare();
        try writeTestText(home.options.config_path.?, "[]");
        const fx = ble_fx.Fixtures;
        try home.bluez.addAdapter(fx.adapter_path, true, false);
        try home.bluez.addBatteryPeripheral(fx.device_path_a, fx.address_a, fx.service_path_a, fx.characteristic_path_a, false, false, false);
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        // Start near the end of the original TTL so the owner's session
        // stays valid while the original advertisement expires.
        try home.tick(rt, runtime.ble_candidate_ttl_ms - 1_000);
        const candidate = rt.ble_candidates.items[0];
        const instance = core.state.instanceId("battery", candidate.identity);
        const start = (try home.admin(rt, .setup, .{ .action = "start", .integration = "battery", .candidate_id = candidate.candidate_id })).setup.step;
        if (refresh) {
            try home.bluez.emitDeviceProperties(fx.device_path_a, &.{.{ .key = "RSSI", .value = .{ .int16 = -55 } }}, &.{});
        }
        try home.tick(rt, runtime.ble_candidate_ttl_ms - 500);
        try home.tick(rt, runtime.ble_candidate_ttl_ms + 1);
        const outcome = (try home.admin(rt, .setup, .{
            .action = "advance",
            .setup_id = start.setup_id,
            .step_token = start.step.information.step_token,
            .input = .{ .type = "confirmation", .confirmed = true },
        })).setup.step.step;
        if (refresh) {
            try std.testing.expect(runtime.decodePublicId(outcome.completion.instance_id).?.eql(instance));
        } else {
            try std.testing.expect(outcome == .recoverable_failure);
            try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Connect"));
            try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
        }
    }
}

test "a completed BLE setup publishes the device and descriptors without a restart" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try home.bluez.addAdapter(ble_fx.Fixtures.adapter_path, true, false);
    try home.bluez.addBatteryPeripheral(
        ble_fx.Fixtures.device_path_a,
        ble_fx.Fixtures.address_a,
        ble_fx.Fixtures.service_path_a,
        ble_fx.Fixtures.characteristic_path_a,
        false,
        false,
        false,
    );
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const candidate = rt.ble_candidates.items[0];
    const instance_id = core.state.instanceId("battery", candidate.identity);
    const start = (try home.admin(rt, .setup, .{ .action = "start", .integration = "battery", .candidate_id = candidate.candidate_id })).setup.step;
    const result = try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = start.setup_id,
        .step_token = start.step.information.step_token,
        .input = .{ .type = "confirmation", .confirmed = true },
    });
    try std.testing.expect(runtime.decodePublicId(result.setup.step.step.completion.instance_id).?.eql(instance_id));
    const board = rt.replication.?;
    const device_id = for (board.state.devices.items) |device| {
        if (runtime.decodePublicId(device.instance_id).?.eql(instance_id)) break device.id;
    } else return error.TestUnexpectedResult;
    for (board.state.descriptors.items) |descriptor| {
        if (descriptor.kind == .battery and std.mem.eql(u8, descriptor.device_id, device_id)) break;
    } else return error.TestUnexpectedResult;
}

test "a public device identity follows the BlueZ address property, not the path, and stale approval cannot transfer" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const fx = ble_fx.Fixtures;
    try home.bluez.addAdapter(fx.adapter_path, true, false);
    try home.bluez.addBatteryPeripheral(fx.device_path_a, fx.address_a, fx.service_path_a, fx.characteristic_path_a, false, false, false);
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const original = rt.ble_candidates.items[0];
    const identity = try home.arena.allocator().dupe(u8, original.identity);
    const step = (try home.admin(rt, .setup, .{ .action = "start", .integration = "battery", .candidate_id = original.candidate_id })).setup.step;
    try home.bluez.emitDeviceProperties(fx.device_path_a, &.{
        .{ .key = "Address", .value = .{ .string = fx.address_b } },
        .{ .key = "AddressType", .value = .{ .string = "public" } },
    }, &.{});
    const moved = ble_fx.makeDeviceFixture(fx.address_a, "public", false, false, false, &fx.battery_uuid_list, &.{}, &.{}, -55, "Moved sensor");
    try home.bluez.emitInterfacesAdded(fx.device_path_b, "org.bluez.Device1", moved.slice());
    try home.tick(rt, 1);
    for (rt.ble_candidates.items) |candidate| {
        if (!std.mem.eql(u8, candidate.device_key, fx.device_path_b)) continue;
        try std.testing.expectEqualStrings(identity, candidate.identity);
        break;
    } else return error.TestUnexpectedResult;
    const result = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = step.setup_id,
        .step_token = step.step.information.step_token,
        .input = .{ .type = "confirmation", .confirmed = true },
    })).setup.step.step;
    try std.testing.expect(result == .recoverable_failure);
    try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Connect"));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
}

test "a random BLE suggestion requires explicit bonding and resumes by pinned identity without pairing again" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const fx = ble_fx.Fixtures;
    try home.bluez.addAdapter(fx.adapter_path, true, false);
    try home.bluez.addBatteryPeripheral(fx.device_path_a, fx.address_a, fx.service_path_a, fx.characteristic_path_a, false, false, false);
    try std.testing.expect(try home.bluez.putProperty(fx.device_path_a, "org.bluez.Device1", "AddressType", .{ .string = "random" }));
    var instance_id: h.PublicId = undefined;
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        const candidate = rt.ble_candidates.items[0];
        const ephemeral = try home.arena.allocator().dupe(u8, candidate.identity);
        const start = (try home.admin(rt, .setup, .{ .action = "start", .integration = "battery", .candidate_id = candidate.candidate_id })).setup.step;
        try std.testing.expectEqualStrings("pair_for_identity", start.step.typed_form.fields[0].name);
        try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Pair"));
        const result = (try home.admin(rt, .setup, .{
            .action = "advance",
            .setup_id = start.setup_id,
            .step_token = start.step.typed_form.step_token,
            .input = .{ .type = "fields", .values = .{ .pair_for_identity = true } },
        })).setup.step.step;
        instance_id = runtime.decodePublicId(result.completion.instance_id).?;
        try std.testing.expect(!instance_id.eql(core.state.instanceId("battery", ephemeral)));
        try std.testing.expect(candidate.stable_identity);
        try std.testing.expectEqual(@as(usize, 1), home.bluez.countCalls("Pair"));
    }
    // At boot a cached BlueZ path alone, without evidence of this bond,
    // must not start a connection or a driver.
    const calls_before = home.bluez.countCalls("Connect");
    try std.testing.expect(try home.bluez.putProperty(fx.device_path_a, "org.bluez.Device1", "Bonded", .{ .boolean = false }));
    const restored = try home.start();
    defer restored.deinit();
    try home.tick(restored, 1_001);
    try std.testing.expectEqual(@as(usize, 0), restored.drivers.items.len);
    try std.testing.expectEqual(calls_before, home.bluez.countCalls("Connect"));
    try home.bluez.emitDeviceProperties(fx.device_path_a, &.{.{ .key = "Bonded", .value = .{ .boolean = true } }}, &.{});
    try home.tick(restored, 2_002);
    try home.tick(restored, 2_003);
    try std.testing.expectEqual(@as(usize, 1), restored.drivers.items.len);
    try std.testing.expect(restored.drivers.items[0].instance_id.eql(instance_id));
    try std.testing.expectEqual(@as(usize, 1), home.bluez.countCalls("Pair"));
}

test "runtime pairs protected BLE only after owner confirmation and rolls back an authentication failure" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const fx = ble_fx.Fixtures;
    try home.bluez.addAdapter(fx.adapter_path, true, false);
    try home.bluez.addBatteryPeripheral(fx.device_path_a, fx.address_a, fx.service_path_a, fx.characteristic_path_a, false, false, false);
    try std.testing.expect(try home.bluez.putProperty(fx.characteristic_path_a, "org.bluez.GattCharacteristic1", "Flags", .{
        .string_array = &.{ "secure-read", "encrypt-authenticated-notify" },
    }));
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const candidate = rt.ble_candidates.items[0];
    var step = (try home.admin(rt, .setup, .{ .action = "start", .integration = "battery", .candidate_id = candidate.candidate_id })).setup.step;
    try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Pair"));
    home.bluez.pair_error = "org.bluez.Error.AuthenticationFailed";
    const failed = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = step.setup_id,
        .step_token = step.step.information.step_token,
        .input = .{ .type = "confirmation", .confirmed = true },
    })).setup.step;
    try std.testing.expect(failed.step.recoverable_failure.retryable);
    try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("ReadValue"));
    try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("StartNotify"));
    try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM instances;"));
    try std.testing.expectEqual(@as(usize, 0), rt.ble_host.?.trackedEnrollmentCount());
    home.bluez.pair_error = null;
    step = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = failed.setup_id,
        .step_token = failed.step.recoverable_failure.step_token,
        .input = .{ .type = "retry" },
    })).setup.step;
    const done = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = step.setup_id,
        .step_token = step.step.information.step_token,
        .input = .{ .type = "confirmation", .confirmed = true },
    })).setup.step;
    try std.testing.expect(done.step == .completion);
    try std.testing.expectEqual(@as(usize, 2), home.bluez.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 1), home.bluez.countCalls("StartNotify"));
    try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Properties.Set"));
}

test "owner reconciles a rotating BLE locator without a second instance, credential or driver" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const fx = ble_fx.Fixtures;
    try home.bluez.addAdapter(fx.adapter_path, true, false);
    try home.bluez.addBatteryPeripheral(fx.device_path_a, fx.address_a, fx.service_path_a, fx.characteristic_path_a, false, false, false);
    try home.bluez.addBatteryPeripheral(fx.device_path_b, fx.address_b, fx.service_path_b, fx.characteristic_path_b, false, false, false);
    try std.testing.expect(try home.bluez.putProperty(fx.device_path_b, "org.bluez.Device1", "AddressType", .{ .string = "random" }));
    const alloc = home.arena.allocator();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const stable = for (rt.ble_candidates.items) |candidate| {
        if (candidate.stable_identity) break candidate;
    } else return error.TestUnexpectedResult;
    const rotating = for (rt.ble_candidates.items) |candidate| {
        if (!candidate.stable_identity) break candidate;
    } else return error.TestUnexpectedResult;
    const start = (try home.admin(rt, .setup, .{ .action = "start", .integration = "battery", .candidate_id = stable.candidate_id })).setup.step;
    const first = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = start.setup_id,
        .step_token = start.step.information.step_token,
        .input = .{ .type = "confirmation", .confirmed = true },
    })).setup.step.step.completion;
    const credentials = try readTestText(alloc, home.options.secret_store_path.?);
    const choose = .{ .action = "start", .integration = "battery", .candidate_id = rotating.candidate_id };
    const unstabilized = (try home.admin(rt, .setup, choose)).setup.step;
    const denied = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = unstabilized.setup_id,
        .step_token = unstabilized.step.typed_form.step_token,
        .input = .{ .type = "confirmation", .confirmed = true },
    })).setup.step.step;
    try std.testing.expect(denied == .recoverable_failure);
    _ = try home.admin(rt, .setup, .{ .action = "cancel", .setup_id = unstabilized.setup_id });
    try std.testing.expectEqual(@as(usize, 0), home.bluez.countCalls("Pair"));
    try home.bluez.emitInterfacesRemoved(fx.device_path_a, &.{"org.bluez.Device1"});
    home.bluez.removePath(fx.device_path_a);
    try home.tick(rt, 1);
    const host = rt.ble_host.?;
    try std.testing.expect(host.enrollmentView(fx.device_path_a).?.rotation_pending);
    const form = (try home.admin(rt, .setup, choose)).setup.step;
    const field = form.step.typed_form.fields[0];
    try std.testing.expectEqualStrings("reconcile_instance", field.name);
    try std.testing.expectEqualStrings(first.instance_id, field.options.?[0].value);
    home.bluez.connect_services_resolved = false;
    const client = try SetupClient.open(&home);
    defer client.close();
    try client.submit(&home, rt, .{
        .action = "advance",
        .setup_id = form.setup_id,
        .step_token = form.step.typed_form.step_token,
        .input = .{ .type = "fields", .values = .{ .reconcile_instance = first.instance_id } },
    });
    try home.tick(rt, 20);
    try std.testing.expect(!client.readable());
    const unresolved = (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration='battery';")).?;
    try std.testing.expect(std.mem.find(u8, unresolved, fx.device_path_a) != null);
    const remaining = host.enrollmentView(fx.device_path_a).?.connect_deadline_mono_ms - rt.clock_view.mono_ms;
    try home.tick(rt, 20 + remaining);
    const timeout = (try client.receive(&home)).recoverable_failure;
    try std.testing.expect(timeout.retryable);
    try std.testing.expect(host.enrollmentView(fx.device_path_a).?.rotation_pending);
    try std.testing.expectEqualStrings(unresolved, (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration='battery';")).?);
    const retry = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = form.setup_id,
        .step_token = timeout.step_token,
        .input = .{ .type = "retry" },
    })).setup.step;
    try client.submit(&home, rt, .{
        .action = "advance",
        .setup_id = retry.setup_id,
        .step_token = retry.step.typed_form.step_token,
        .input = .{ .type = "fields", .values = .{ .reconcile_instance = first.instance_id } },
    });
    try std.testing.expect(!client.readable());
    try home.bluez.emitServicesResolved(fx.device_path_b, true);
    try home.tick(rt, 100 + remaining);
    const bound = (try client.receive(&home)).completion;
    try std.testing.expectEqualStrings(first.instance_id, bound.instance_id);
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
    try std.testing.expect(!host.enrollmentView(fx.device_path_a).?.rotation_pending);
    try std.testing.expectEqual(@as(usize, 1), rt.drivers.items.len);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM instances;"));
    const spec = (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration='battery';")).?;
    try std.testing.expect(std.mem.find(u8, spec, fx.device_path_b) != null);
    try std.testing.expect(std.mem.find(u8, spec, rotating.identity) == null);
    try std.testing.expectEqualStrings(credentials, try readTestText(alloc, home.options.secret_store_path.?));
    try home.tick(rt, 101 + remaining);
    try std.testing.expectEqualStrings(fx.device_path_b, home.bluez.lastCall("Connect").?.path);
    try std.testing.expectEqual(@as(usize, 1), home.bluez.countCalls("Pair"));
}

test "failed BLE setup rolls back the credential and keeps the remaining redaction list usable" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try home.bluez.addAdapter(ble_fx.Fixtures.adapter_path, true, false);
    try home.bluez.addBatteryPeripheral(
        ble_fx.Fixtures.device_path_a,
        ble_fx.Fixtures.address_a,
        ble_fx.Fixtures.service_path_a,
        ble_fx.Fixtures.characteristic_path_a,
        false,
        false,
        false,
    );
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const alloc = home.arena.allocator();
    const start = try home.exchange(rt, try std.fmt.allocPrint(alloc,
        \\{{"v":1,"kind":"setup","request_id":"start","body":{{"action":"start","integration":"battery","candidate_id":"{s}"}}}}
    , .{rt.ble_candidates.items[0].candidate_id}));
    const step = start.body.setup.step;
    rt.storage.?.setInjectedFailure(.disk_full);
    const failed = try home.exchange(rt, try std.fmt.allocPrint(alloc,
        \\{{"v":1,"kind":"setup","request_id":"confirm","body":{{"action":"advance","setup_id":"{s}","step_token":"{s}","input":{{"type":"confirmation","confirmed":true}}}}}}
    , .{ step.setup_id, step.step.information.step_token }));
    rt.storage.?.setInjectedFailure(.none);
    try std.testing.expectEqualStrings("Device configuration could not be saved.", failed.body.setup.step.step.recoverable_failure.message);
    try std.testing.expectEqual(@as(usize, 1), rt.logger.redact_values.len);
    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("still [redacted]", rt.logger.redactInto("still retained-fixture-secret", &buf));
    rt.logger.info("after rollback: {s}", .{"retained-fixture-secret"});
    const secrets = try readTestText(alloc, home.options.secret_store_path.?);
    try std.testing.expect(std.mem.find(u8, secrets, "battery:") == null);
}

test "IPC snapshot associates descriptors and observations with the owning opaque device" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    var staging = ipc.SnapshotStager.init(std.testing.allocator);
    defer staging.deinit();
    try std.testing.expectEqual(ipc.ApplyOutcome.committed, try staging.apply(try home.snapshot(rt)));
    const snapshot = staging.current().?;
    try std.testing.expect(snapshot.devices.len >= 2 and snapshot.descriptors.len > 0 and snapshot.observations.len > 0);
    const remote = &rt.replication.?.state;
    try std.testing.expectEqual(snapshot.descriptors.len, remote.descriptors.items.len);
    try std.testing.expectEqual(snapshot.observations.len, remote.observations.items.len);
    inline for (.{ snapshot.descriptors, snapshot.observations, remote.descriptors.items, remote.observations.items }) |rows| {
        for (rows) |row| {
            const capability = rt.engine.state.capabilityById(runtime.decodePublicId(row.target).?).?;
            var buf: [32]u8 = undefined;
            try std.testing.expectEqualStrings(runtime.encodePublicId(capability.device_id, &buf), row.device_id);
            for (snapshot.devices) |device| {
                if (std.mem.eql(u8, device.id, row.device_id)) break;
            } else return error.TestUnexpectedResult;
        }
    }
    const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
    _ = try stage4Command(rt, "observe-remote-delta", power, .{ .boolean = true });
    for (remote.observations.items) |row| {
        if (!runtime.decodePublicId(row.target).?.eql(power.id)) continue;
        try std.testing.expect(row.value.boolean);
        try std.testing.expect(runtime.decodePublicId(row.device_id).?.eql(power.device_id));
        break;
    } else return error.TestUnexpectedResult;
}

test "Daikin typed form round trips option symbols separately from human labels" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var token: h.StepToken = @splat(1);
    var flow = h.Flow{
        .ptr = &token,
        .integration_id = "daikin",
        .candidate = .{ .advertisement = .{} },
        .token_fn = struct {
            fn next(_: *anyopaque) h.StepToken {
                return @splat(1);
            }
        }.next,
    };
    const step = try release_registry.setup(release_registry.driverIndex("daikin").?, &flow, .start);
    var out = std.Io.Writer.Allocating.init(alloc);
    const prefix =
        \\{"v":1,"kind":"setup","request_id":"form","body":{"action":"step","setup_id":"flow","step":{"type":"typed_form","step_token":"token","fields":
    ;
    try out.writer.writeAll(prefix);
    try ipc.writeSetupFields(&out.writer, step.form.fields);
    try out.writer.writeAll("}}}");
    const reply = try ipc.parseEnvelope(alloc, out.written());
    for (reply.body.setup.step.step.typed_form.fields) |field| {
        if (field.kind != .@"enum") continue;
        const options = field.options.?;
        try std.testing.expectEqualStrings("local_lan", options[0].value);
        try std.testing.expectEqualStrings("onecta_cloud", options[1].value);
        try std.testing.expectEqualStrings("ONECTA cloud (Internet-dependent)", options[1].label);
        break;
    } else return error.TestUnexpectedResult;
    try std.testing.expectError(error.InvalidType, ipc.parseEnvelope(alloc, prefix ++
        \\[{"name":"protocol","kind":"enum","options":["Local"]}]}}}
    ));
}

test "a pending locator cannot be confirmed after its advertisement expires" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    _ = try rt.discovery_engine.onAdvertisement(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_hue._tcp.local.",
        .instance_name = "claimed bridge",
        .addresses = &.{"192.168.1.99"},
        .port = 443,
        .attributes = "bridgeid=001788fffe123456;name=untrusted",
        .expires_mono_ms = 60_000,
    });
    const pending = (try home.admin(rt, .discovery, .{ .action = "pending_locators" })).discovery.pending_locators_result.locators[0];
    try home.tick(rt, pending.expires_mono_ms);
    const expired = try home.admin(rt, .discovery, .{
        .action = "confirm_locator",
        .key = pending.key,
        .interface = pending.interface,
        .address = pending.address,
        .port = pending.port,
    });
    try std.testing.expectEqualStrings("conflict", expired.@"error".code);
    try std.testing.expectEqualStrings("192.0.2.10", try home.endpoint(rt));
    try std.testing.expectEqual(@as(usize, 0), (try home.admin(rt, .discovery, .{ .action = "pending_locators" })).discovery.pending_locators_result.locators.len);
}

test "spoofed Hue TXT never migrates credentials and confirmation is bound to the reviewed endpoint" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    const claim = try rt.discovery_engine.onAdvertisement(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_hue._tcp.local.",
        .instance_name = "claimed bridge",
        .addresses = &.{ "169.254.10.59", "192.168.1.99", "fdbb:c479:da2b:4da6:eeb5:faff:fea3:102f" },
        .port = 443,
        .attributes = "bridgeid=001788fffe123456;name=untrusted",
        .expires_mono_ms = 60_000,
    });
    try std.testing.expect(claim.status == .verification_required);
    const key = claim.key.?;
    try home.tick(rt, 100);
    try std.testing.expect(!rt.discovery_engine.credentialReuseAllowed(key));
    try std.testing.expectError(error.CredentialReuseUnverified, rt.confirmEndpointChange(.{ .channel = .remote }, key, "eth0", "192.168.1.99", 443));
    try std.testing.expectError(error.CredentialReuseUnverified, rt.confirmEndpointChange(core.Actor.localOwner(), key, "eth0", "192.168.1.98", 443));
    try std.testing.expectEqualStrings("192.0.2.10", try home.endpoint(rt));
    try rt.startServer();
    const pending = (try home.admin(rt, .discovery, .{ .action = "pending_locators" })).discovery.pending_locators_result.locators;
    try std.testing.expectEqual(@as(usize, 2), pending.len);
    try std.testing.expectEqualStrings("192.168.1.99", pending[0].address);
    const locator = pending[1];
    try std.testing.expectEqualStrings("fdbb:c479:da2b:4da6:eeb5:faff:fea3:102f", locator.address);
    var key_buf: [ipc.max_locator_key_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(key, try std.fmt.hexToBytes(&key_buf, locator.key));
    try std.testing.expect(std.mem.indexOfScalar(u8, locator.key, 0x1f) == null);
    try std.testing.expectEqualStrings("001788fffe123456", locator.identity);
    try std.testing.expect(runtime.decodePublicId(locator.instance_id).?.eql(rt.drivers.items[0].instance_id));
    const mismatch = try home.admin(rt, .discovery, .{
        .action = "confirm_locator",
        .key = locator.key,
        .interface = locator.interface,
        .address = "192.168.1.98",
        .port = locator.port,
    });
    try std.testing.expectEqualStrings("conflict", mismatch.@"error".code);
    try std.testing.expectEqualStrings("192.0.2.10", try home.endpoint(rt));
    const confirm = .{
        .action = "confirm_locator",
        .key = locator.key,
        .interface = locator.interface,
        .address = locator.address,
        .port = locator.port,
    };
    try std.testing.expect((try home.admin(rt, .discovery, confirm)).discovery == .locator_confirmed);
    try std.testing.expectEqualStrings("conflict", (try home.admin(rt, .discovery, confirm)).@"error".code);
    try std.testing.expectEqualStrings(locator.address, try home.endpoint(rt));
    try std.testing.expect(rt.discovery_engine.credentialReuseAllowed(key));
    try std.testing.expect(std.mem.find(u8, rt.drivers.items[0].settings_json, "untrusted") == null);
}

test "dirty replication preserves dense inventory order, then availability, including same-time symbols and expiry" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const config = try stage4DaikinConfig("unit-living", "[]");
    defer std.testing.allocator.free(config);
    try writeTestText(home.options.config_path.?, config);
    try writeTestText(home.options.simulator_state_path.?, stage4_daikin_runtime_state);
    const rt = try home.start();
    defer rt.deinit();
    try settleObservations(rt);
    const board = rt.replication.?;
    const device = findRuntimeDevice(rt, "unit-living").?;
    const mode = stage4Capability(rt, "unit-living", .climate_mode).?;
    const target = stage4Capability(rt, "unit-living", .target_temperature).?;
    const before = board.currentRevision();
    const delta_start = board.ring.items.len;
    const checks = rt.replication_checks;
    const first = if (mode.handle.index < target.handle.index) mode else target;
    const second = if (mode.handle.index < target.handle.index) target else mode;
    for ([_]*core.state.Capability{ second, first }) |cap| {
        const value: h.Value = if (cap.kind == .climate_mode) .{ .symbol = "heat" } else .{ .integer = 210 };
        _ = try rt.engine.observe(cap.id, value, .confirmed, stage3_utc_base + 10, .driver);
    }
    rt.setReachable(device.instance_id, false);
    try home.tick(rt, 10);
    try std.testing.expectEqual(before + 3, board.currentRevision());
    try std.testing.expectEqual(checks + 3, rt.replication_checks);
    const deltas = board.ring.items[delta_start..];
    for ([_]h.PublicId{ first.id, second.id, device.id }, 0..) |id, i| {
        var text: [32]u8 = undefined;
        try std.testing.expect(std.mem.find(u8, deltas[i].body, runtime.encodePublicId(id, &text)) != null);
    }
    try std.testing.expect(std.mem.find(u8, deltas[2].body, "\"available\":false") != null);
    _ = try rt.engine.observe(mode.id, .{ .symbol = "off" }, .confirmed, stage3_utc_base + 10, .driver);
    try home.tick(rt, 11);
    try settleObservations(rt);
    try std.testing.expectEqual(before + 4, board.currentRevision());
    try std.testing.expectEqual(@as(i64, 2), try dbCount(rt, "SELECT count(DISTINCT symbol_value) FROM samples WHERE observed_utc_ms = 1700000000010 AND symbol_value IN ('heat','off');"));
    const expiry = 11 + mode.descriptor.freshness_policy.max_age_ms.?;
    try home.tick(rt, expiry + 1);
    try settleObservations(rt);
    try std.testing.expectEqual(h.Quality.stale, mode.state.quality);
    for (board.state.observations.items) |row| {
        if (!runtime.decodePublicId(row.target).?.eql(mode.id)) continue;
        try std.testing.expectEqual(h.Quality.stale, row.quality);
        try std.testing.expectEqual(mode.state.revision, row.revision);
        break;
    } else return error.TestUnexpectedResult;
    try std.testing.expectEqual(mode.state.revision, rt.last_persisted_revision.get(core.state.idKey(mode.id)).?);
}

test "climate availability deltas survive disabled lighting and resume after filtering" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const config = try stage4DaikinConfig("unit-living", "[]");
    defer std.testing.allocator.free(config);
    try writeTestText(home.options.config_path.?, config);
    try writeTestText(home.options.simulator_state_path.?, stage4_daikin_runtime_state);
    const rt = try home.start();
    defer rt.deinit();
    const board = rt.replication.?;
    const device = findRuntimeDevice(rt, "unit-living").?;
    const key = core.state.idKey(device.id);
    try board.setChannel(.lighting, false);
    try board.setChannel(.climate, false);
    try board.setChannel(.sensors, false);
    rt.setReachable(device.instance_id, false);
    try home.tick(rt, 10);
    try std.testing.expect(rt.replication_synced_devices.get(key).?);
    for (board.state.devices.items) |row| try std.testing.expect(!runtime.decodePublicId(row.id).?.eql(device.id));
    // The Daikin unit still has a visible measured-temperature capability.
    try board.setChannel(.sensors, true);
    const projected = for (board.state.devices.items) |*candidate| {
        if (runtime.decodePublicId(candidate.id).?.eql(device.id)) break candidate;
    } else return error.TestUnexpectedResult;
    const before = board.currentRevision();
    try home.tick(rt, 20);
    try std.testing.expect(!rt.replication_synced_devices.get(key).?);
    try std.testing.expect(!projected.available);
    try std.testing.expectEqual(before + 1, board.currentRevision());
    rt.setReachable(device.instance_id, true);
    try home.tick(rt, 30);
    try std.testing.expect(rt.replication_synced_devices.get(key).?);
    try std.testing.expect(projected.available);
    try std.testing.expectEqual(before + 2, board.currentRevision());
}

test "restart reconciles in-flight effects from fresh observations without replay or restored-state guesses" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const power_id = blk: {
        const rt = try home.start();
        defer rt.deinit();
        const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?.id;
        const brightness = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .brightness).?.id;
        _ = try rt.storage.?.commitCommandIntent(.{
            .principal = "owner",
            .command_id = @splat(1),
            .fingerprint = @splat(1),
            .capability_id = power,
            .status = .submitted,
            .desired = .{ .boolean = true },
            .created_utc_ms = stage3_utc_base,
        });
        _ = try rt.storage.?.commitCommandIntent(.{
            .principal = "owner",
            .command_id = @splat(2),
            .fingerprint = @splat(2),
            .capability_id = brightness,
            .status = .accepted,
            .desired = .{ .integer = 99 },
            .created_utc_ms = stage3_utc_base,
        });
        break :blk power;
    };
    try writeStage3SimState(std.testing.allocator, home.options.simulator_state_path.?, true, false, true, 10);
    try writeSimClock(home.options.sim_clock_path.?, 2_000, stage3_utc_base + 1_000);
    {
        const rt = try home.start();
        defer rt.deinit();
        try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM commands WHERE status = 'confirmed';"));
        try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT count(*) FROM commands WHERE status = 'failed';"));
        try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM latest WHERE pending_command_id IS NOT NULL;"));
        try std.testing.expectEqual(@as(u64, 0), rt.simulator.?.writeCount());
        _ = try rt.storage.?.commitCommandIntent(.{
            .principal = "owner",
            .command_id = @splat(3),
            .fingerprint = @splat(3),
            .capability_id = power_id,
            .status = .submitted,
            .desired = .{ .boolean = true },
            .created_utc_ms = stage3_utc_base + 1_000,
        });
    }
    try writeTestText(home.options.secret_store_path.?, "{}");
    const offline = try home.start();
    defer offline.deinit();
    try std.testing.expectEqual(@as(i64, 1), try dbCount(offline, "SELECT count(*) FROM commands WHERE status = 'unknown';"));
    try std.testing.expectEqual(@as(u64, 0), offline.simulator.?.writeCount());
}

test "quota retries keep the source cursor and spool bounded and seal each recovered event once" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.config_path = null;
    home.options.archive_seal_interval_ms = 100;
    home.options.archive_quota_capacity_bytes = 128;
    home.options.archive_quota_reserved_db_bytes = 127;
    const rt = try home.start();
    defer rt.deinit();
    const ar = rt.archive.?;
    _ = try rt.storage.?.appendEvent(.{ .utc_ms = stage3_utc_base, .kind = "test_event" });
    for (0..4) |index| {
        try home.tick(rt, 86_400_000 + index * 100);
        try std.testing.expect(ar.spool.quota.paused);
        try std.testing.expectEqual(@as(usize, 0), ar.spool.active.count());
        try std.testing.expectEqual(@as(i64, 0), try dbCount(rt, "SELECT count(*) FROM archive_records WHERE kind LIKE 'source_cursor:%';"));
    }
    ar.spool.quota.capacity_bytes = 1 << 20;
    try home.tick(rt, 86_401_000);
    try home.tick(rt, 86_402_000);
    try std.testing.expect(!ar.spool.quota.paused);
    try std.testing.expectEqual(@as(i64, 1), try dbCount(rt, "SELECT sum(row_count) FROM archive_jobs WHERE stream = 'semantic_events';"));
}

test "operations exports rotate correlations without changing them within an export" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.config_path = null;
    home.options.archive_ops_enabled = true;
    home.options.archive_ops_sampled = true;
    home.options.archive_ops_repo = "owner/ops";
    home.options.archive_ops_export_salt = @as([16]u8, @splat(1));
    home.options.archive_seal_interval_ms = 100;
    var sample = @import("archive").ops.TraceSample{
        .trace_id = @splat(0x55),
        .ts_utc_ms = stage3_utc_base,
        .service = "core",
        .operation = "command_dispatch",
        .outcome = "ok",
        .duration_us = 42,
    };
    const alloc = home.arena.allocator();
    const day_two = blk: {
        const rt = try home.start();
        defer rt.deinit();
        const ar = rt.archive.?;
        const exporter = ar.opsPtrPublic().?;
        exporter.observeTrace(sample);
        exporter.observeTrace(sample);
        const rows = exporter.aggregator.sampled.items;
        const correlation = try alloc.dupe(u8, rows[0].correlation_id);
        try std.testing.expectEqualStrings(correlation, rows[1].correlation_id);
        try home.tick(rt, 86_400_000);
        try std.testing.expectEqual(@as(u64, 1), ar.stats.ops_flushes);
        sample.ts_utc_ms += 86_400_000;
        exporter.observeTrace(sample);
        const current = exporter.aggregator.sampled.items;
        const next = current[current.len - 1].correlation_id;
        try std.testing.expect(!std.mem.eql(u8, correlation, next));
        break :blk try alloc.dupe(u8, next);
    };
    // Same path, board, configured salt, day and raw trace ID; new export.
    const restarted = try home.start();
    defer restarted.deinit();
    const fresh = restarted.archive.?.opsPtrPublic().?;
    fresh.observeTrace(sample);
    try std.testing.expect(!std.mem.eql(u8, day_two, fresh.aggregator.sampled.items[0].correlation_id));
}

const TraceCapture = struct {
    records: [64]h.trace.Record = undefined,
    len: usize = 0,

    fn emit(ptr: *anyopaque, record: *const h.trace.Record) h.trace.SinkError!void {
        const self: *TraceCapture = @ptrCast(@alignCast(ptr));
        if (self.len == self.records.len) return error.WouldBlock;
        self.records[self.len] = record.*;
        self.len += 1;
    }
};

test "trusted IPC traces link validation, durability and dispatch without exporting command fields" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.ai_sim_fake = true;
    var capture = TraceCapture{};
    const rt = try home.start();
    defer rt.deinit();
    try settleObservations(rt);
    rt.trace.deinit();
    rt.trace = try h.Trace.init(std.testing.allocator, .{
        .seed = 1,
        .success_sample_every = 1,
        .sink = .{ .ptr = &capture, .emit_fn = TraceCapture.emit },
    });
    try rt.startServer();
    const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
    var target_buf: [32]u8 = undefined;
    const target = runtime.encodePublicId(power.id, &target_buf);
    const incoming = "00-0123456789abcdef0123456789abcdef-1234567890abcdef-00";
    const parent = try h.TraceContext.parseTraceparent(incoming);
    const reply = try home.exchange(rt, try std.fmt.allocPrint(home.arena.allocator(),
        \\{{"v":1,"kind":"command","request_id":"private-request","traceparent":"{s}","body":{{"command_id":"private-command","target":"{s}","value":true,"expected_epoch":"{s}","expected_revision":"{d}"}}}}
    , .{ incoming, target, rt.epoch, power.state.revision }));
    try std.testing.expectEqual(ipc.CommandStatus.confirmed, reply.body.result.status);
    const response = reply.trace_context.?;
    try std.testing.expectEqual(parent.trace_id, response.trace_id);
    try std.testing.expect(!std.mem.eql(u8, &response.span_id, &parent.span_id));
    const worker = rt.ai_worker orelse return error.TestUnexpectedResult;
    var completion = try worker.inferencePtr().complete(std.testing.allocator, .{
        .user_prompt = "private-prompt",
        .parent_trace = response,
    });
    defer completion.deinit(std.testing.allocator);
    _ = rt.trace.flush();
    const stats = rt.trace.stats();
    try std.testing.expectEqual(stats.spans_started, stats.spans_finished);
    var counts: [h.trace.operation_count]usize = @splat(0);
    for (capture.records[0..capture.len]) |record| {
        if (!std.mem.eql(u8, &record.trace_id, &parent.trace_id)) continue;
        counts[@backingInt(record.operation)] += 1;
        if (record.operation == .ipc_request) {
            try std.testing.expectEqual(parent.span_id, record.parent_span_id.?);
            try std.testing.expectEqual(response.span_id, record.span_id);
        }
        var buffer: [1024]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buffer);
        try record.writeJson(&writer);
        for ([_][]const u8{ target, "private-request", "private-command", "retained-fixture-secret", "private-prompt" }) |text| {
            try std.testing.expect(std.mem.find(u8, writer.buffered(), text) == null);
        }
    }
    for ([_]h.trace.Operation{ .ipc_request, .command_validate, .command_accept, .command_dispatch, .command_readback, .model_call }) |operation| {
        try std.testing.expectEqual(@as(usize, 1), counts[@backingInt(operation)]);
    }
    try std.testing.expect(counts[@backingInt(h.trace.Operation.storage_transaction)] >= 1);
}

test "IPC refuses zero trace or parent span IDs and starts an independent trace on untrusted ingress" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    for ([_][]const u8{
        "00-00000000000000000000000000000000-1234567890abcdef-01",
        "00-0123456789abcdef0123456789abcdef-0000000000000000-01",
        "01-0123456789abcdef0123456789abcdef-1234567890abcdef-01",
    }) |header| {
        const request = try std.fmt.allocPrint(alloc,
            \\{{"v":1,"kind":"result","request_id":"test","traceparent":"{s}","body":{{"command_id":"c","status":"accepted"}}}}
        , .{header});
        try std.testing.expectError(error.InvalidValue, ipc.parseEnvelope(alloc, request));
    }
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    var trace = try h.Trace.init(std.testing.allocator, .{ .seed = 42 });
    defer trace.deinit();
    var server = try ipc.Server.init(std.testing.allocator, .{
        .socket_dir = root,
        .enable_local = false,
        .trace = &trace,
        .remote_peers = &.{.{ .uid = @intCast(std.os.linux.getuid()), .identity = .remote_connector }},
    });
    defer server.deinit();
    const path = try std.fs.path.join(alloc, &.{ root, "remote.sock" });
    const denied = try ipc.exchangeForTest(alloc, &server, path,
        \\{"v":1,"kind":"setup","request_id":"untrusted","traceparent":"00-0123456789abcdef0123456789abcdef-1234567890abcdef-01","body":{"action":"cancel","setup_id":"session"}}
    );
    try std.testing.expect(denied.kind == .@"error");
    const untrusted = try h.TraceContext.parseTraceparent("00-0123456789abcdef0123456789abcdef-1234567890abcdef-01");
    try std.testing.expect(!std.mem.eql(u8, &untrusted.trace_id, &denied.trace_context.?.trace_id));
}

const DtlsScriptOperation = enum { open, send, poll, close, mint };

fn dtlsScriptCall(client: *runtime.TransportClient, operation: DtlsScriptOperation) h.DriverError!void {
    const dtls = client.dtlsTransport();
    switch (operation) {
        .open => {
            var session_id: u64 = 0;
            return dtls.open(.{
                .endpoint = "192.168.1.50",
                .port = 49154,
                .certificate_chain_pem = "CERT",
                .private_key_pem = "KEY",
            }, &session_id);
        },
        .send => return dtls.send(7, "hello", 3_000),
        .poll => {
            var result: h.DtlsPollResult = .{};
            return dtls.poll(7, 0, 0, 8, &result);
        },
        .close => return dtls.close(7, 1_000),
        .mint => {
            var certificate: h.DtlsCertificate = undefined;
            return dtls.mintCertificate(&certificate);
        },
    }
}

const DtlsErrorCase = struct {
    operation: DtlsScriptOperation,
    reply: []const u8,
    expected: h.DriverError = error.InvalidResponse,
    frame_len: ?u32 = null,
};

const dtls_failure_prefix = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":false,\"error\":";

test "dtls v2 frames cover mint open send poll close and borrowed response lifetimes" {
    var home = TestHome.init();
    defer home.deinit();
    const socket = try DeviceTransportServer.path(&home);
    const script = [_]DeviceTransportServer.Exchange{
        .{
            .request =
            \\{"v":2,"request_id":1,"protocol":"dtls","operation":"mint_certificate"}
            ,
            .reply =
            \\{"v":2,"request_id":1,"protocol":"dtls","ok":true,"certificate_pem_b64":"Q0VSVA==","private_key_pem_b64":"S0VZ"}
            ,
        },
        .{
            .request =
            \\{"v":2,"request_id":2,"protocol":"dtls","operation":"open","endpoint":"192.168.1.50","port":49154,"timeout_ms":12000,"mtu":1200,"certificate_chain_pem":"CERT","private_key_pem":"KEY"}
            ,
            .reply =
            \\{"v":2,"request_id":2,"protocol":"dtls","ok":true,"session_id":7,"dtls_version":"DTLSv1.2","cipher_suite":"ECDHE-ECDSA-AES128-GCM-SHA256"}
            ,
        },
        .{
            .request =
            \\{"v":2,"request_id":3,"protocol":"dtls","operation":"send","session_id":7,"payload_b64":"aGVsbG8=","timeout_ms":3000}
            ,
            .reply =
            \\{"v":2,"request_id":3,"protocol":"dtls","ok":true,"sent":true}
            ,
        },
        .{
            .request =
            \\{"v":2,"request_id":4,"protocol":"dtls","operation":"poll","session_id":7,"after_seq":4,"wait_ms":50,"max_events":8}
            ,
            .reply =
            \\{"v":2,"request_id":4,"protocol":"dtls","ok":true,"events":[{"seq":5,"payload_b64":"b25l"},{"seq":6,"payload_b64":"dHdv"}],"latest_seq":6,"gap":{"after_seq":4,"dropped":1},"close_reason":"idle"}
            ,
        },
        .{
            .request =
            \\{"v":2,"request_id":5,"protocol":"dtls","operation":"close","session_id":7,"timeout_ms":1000}
            ,
            .reply =
            \\{"v":2,"request_id":5,"protocol":"dtls","ok":true}
            ,
        },
    };
    var server: DeviceTransportServer = undefined;
    try server.start(socket, &script);
    defer server.deinit();
    var client = try runtime.TransportClient.init(std.testing.allocator, socket);
    defer client.deinit();
    const dtls = client.dtlsTransport();

    var certificate: h.DtlsCertificate = undefined;
    try dtls.mintCertificate(&certificate);
    try std.testing.expectEqualStrings("CERT", certificate.certificate_pem);
    try std.testing.expectEqualStrings("KEY", certificate.private_key_pem);
    try std.testing.expectEqual(@as(usize, 2), client.dtls_buffers.items.len);

    var session_id: u64 = 0;
    // Reuse the borrowed certificate as the next call's input. The client
    // must serialize it before releasing the previous response buffers.
    try dtls.open(.{
        .endpoint = "192.168.1.50",
        .port = 49154,
        .certificate_chain_pem = certificate.certificate_pem,
        .private_key_pem = certificate.private_key_pem,
    }, &session_id);
    try std.testing.expectEqual(@as(u64, 7), session_id);
    try std.testing.expectEqual(@as(usize, 0), client.dtls_buffers.items.len);

    try dtls.send(session_id, "hello", 3_000);
    var poll: h.DtlsPollResult = .{};
    try dtls.poll(session_id, 4, 50, 8, &poll);
    try std.testing.expectEqual(@as(u64, 6), poll.latest_seq);
    try std.testing.expectEqual(@as(usize, 2), poll.events.len);
    try std.testing.expectEqual(@as(u64, 5), poll.events[0].seq);
    try std.testing.expectEqualStrings("one", poll.events[0].payload);
    try std.testing.expectEqual(@as(u64, 6), poll.events[1].seq);
    try std.testing.expectEqualStrings("two", poll.events[1].payload);
    try std.testing.expectEqual(@as(?u64, 4), poll.gap_after_seq);
    try std.testing.expectEqual(@as(u32, 1), poll.gap_dropped);
    try std.testing.expectEqual(h.DtlsCloseReason.idle, poll.close_reason.?);
    try std.testing.expectEqual(@as(usize, 2), client.dtls_buffers.items.len);

    try dtls.close(session_id, 1_000);
    try std.testing.expectEqual(@as(usize, 0), client.dtls_buffers.items.len);
    try std.testing.expectEqual(@as(usize, 0), client.dtls_events.len);
    try server.finish();
}

test "dtls v2 rejects malformed correlated responses and maps every service error" {
    var home = TestHome.init();
    defer home.deinit();
    const socket = try DeviceTransportServer.path(&home);
    const cases = [_]DtlsErrorCase{
        .{ .operation = .mint, .reply = dtls_failure_prefix ++ "\"unauthorized\"}", .expected = error.Unauthorized },
        .{ .operation = .send, .reply = dtls_failure_prefix ++ "\"timeout\"}", .expected = error.Timeout },
        .{ .operation = .poll, .reply = dtls_failure_prefix ++ "\"transport\"}", .expected = error.Transport },
        .{ .operation = .close, .reply = dtls_failure_prefix ++ "\"invalid_response\"}", .expected = error.InvalidResponse },
        .{ .operation = .open, .reply = dtls_failure_prefix ++ "\"invalid_config\"}", .expected = error.InvalidConfig },
        .{ .operation = .send, .reply = dtls_failure_prefix ++ "\"busy\"}", .expected = error.Busy },
        .{ .operation = .poll, .reply = dtls_failure_prefix ++ "\"closed\"}", .expected = error.Offline },
        .{ .operation = .close, .reply = dtls_failure_prefix ++ "\"other\"}", .expected = error.Transport },
        .{ .operation = .open, .reply = dtls_failure_prefix ++ "\"unauthorized\",\"sent\":true}" },
        .{ .operation = .open, .reply = "not json" },
        .{ .operation = .open, .reply = "{\"v\":1,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"session_id\":7,\"dtls_version\":\"DTLSv1.2\",\"cipher_suite\":\"cipher\"}" },
        .{ .operation = .open, .reply = "{\"v\":2,\"request_id\":2,\"protocol\":\"dtls\",\"ok\":true,\"session_id\":7,\"dtls_version\":\"DTLSv1.2\",\"cipher_suite\":\"cipher\"}" },
        .{ .operation = .open, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"http\",\"ok\":true,\"session_id\":7,\"dtls_version\":\"DTLSv1.2\",\"cipher_suite\":\"cipher\"}" },
        .{ .operation = .open, .reply = "{\"v\":\"2\",\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"session_id\":7,\"dtls_version\":\"DTLSv1.2\",\"cipher_suite\":\"cipher\"}" },
        .{ .operation = .open, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"session_id\":\"7\",\"dtls_version\":\"DTLSv1.2\",\"cipher_suite\":\"cipher\"}" },
        .{ .operation = .open, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"session_id\":7,\"cipher_suite\":\"cipher\"}" },
        .{ .operation = .open, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"session_id\":7,\"dtls_version\":\"DTLSv1.2\",\"cipher_suite\":\"cipher\",\"sent\":true}" },
        .{ .operation = .send, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"sent\":false}" },
        .{ .operation = .send, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"sent\":\"true\"}" },
        .{ .operation = .poll, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"latest_seq\":0,\"gap\":null,\"close_reason\":null}" },
        .{ .operation = .poll, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"events\":[{\"seq\":1,\"payload_b64\":\"%%%\"}],\"latest_seq\":1,\"gap\":null,\"close_reason\":null}" },
        .{ .operation = .poll, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"events\":[{\"seq\":1,\"payload_b64\":\"b25\"}],\"latest_seq\":1,\"gap\":null,\"close_reason\":null}" },
        .{ .operation = .poll, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"events\":[],\"latest_seq\":0,\"gap\":null,\"close_reason\":\"bogus\"}" },
        .{ .operation = .poll, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"events\":[],\"latest_seq\":0,\"gap\":{\"after_seq\":0,\"dropped\":4294967296},\"close_reason\":null}" },
        .{ .operation = .poll, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"events\":[{\"seq\":1,\"payload_b64\":\"\"},{\"seq\":2,\"payload_b64\":\"\"},{\"seq\":3,\"payload_b64\":\"\"},{\"seq\":4,\"payload_b64\":\"\"},{\"seq\":5,\"payload_b64\":\"\"},{\"seq\":6,\"payload_b64\":\"\"},{\"seq\":7,\"payload_b64\":\"\"},{\"seq\":8,\"payload_b64\":\"\"},{\"seq\":9,\"payload_b64\":\"\"}],\"latest_seq\":9,\"gap\":null,\"close_reason\":null}" },
        .{ .operation = .mint, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"certificate_pem_b64\":\"%%%\",\"private_key_pem_b64\":\"S0VZ\"}" },
        .{ .operation = .mint, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"certificate_pem_b64\":\"Q0VSVA==\"}" },
        .{ .operation = .close, .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"sent\":true}" },
        .{ .operation = .open, .frame_len = 512 * 1024 + 1, .reply = "" },
    };
    var exchanges: [cases.len]DeviceTransportServer.Exchange = undefined;
    for (cases, 0..) |case, index| {
        exchanges[index] = .{ .reply = case.reply, .frame_len = case.frame_len };
    }
    var server: DeviceTransportServer = undefined;
    try server.start(socket, &exchanges);
    defer server.deinit();
    for (cases) |case| {
        var client = try runtime.TransportClient.init(std.testing.allocator, socket);
        defer client.deinit();
        try std.testing.expectError(case.expected, dtlsScriptCall(&client, case.operation));
    }
    try server.finish();
}

test "dtls v2 rejects invalid requests before connecting to the service" {
    var home = TestHome.init();
    defer home.deinit();
    const socket = try DeviceTransportServer.path(&home);
    var client = try runtime.TransportClient.init(std.testing.allocator, socket);
    defer client.deinit();
    const dtls = client.dtlsTransport();
    var session_id: u64 = 0;
    const valid = h.DtlsOpenOptions{
        .endpoint = "192.168.1.50",
        .port = 49154,
        .certificate_chain_pem = "CERT",
        .private_key_pem = "KEY",
    };
    var options = valid;
    options.endpoint = "";
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.endpoint = "bad\nhost";
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.endpoint = "8.8.8.8";
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.port = 0;
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.timeout_ms = 0;
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.timeout_ms = 60_001;
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.mtu = 575;
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.mtu = 1501;
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.certificate_chain_pem = "";
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    options = valid;
    options.private_key_pem = "";
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    const oversized_certificate = try home.arena.allocator().alloc(u8, 32 * 1024 + 1);
    @memset(oversized_certificate, 'A');
    options = valid;
    options.certificate_chain_pem = oversized_certificate;
    try std.testing.expectError(error.InvalidConfig, dtls.open(options, &session_id));
    const oversized_payload = try home.arena.allocator().alloc(u8, 16 * 1024 + 1);
    @memset(oversized_payload, 'x');
    try std.testing.expectError(error.InvalidConfig, dtls.send(1, oversized_payload, 1_000));
    try std.testing.expectError(error.InvalidConfig, dtls.send(1, "x", 0));
    try std.testing.expectError(error.InvalidConfig, dtls.send(1, "x", 60_001));
    var poll: h.DtlsPollResult = .{};
    try std.testing.expectError(error.InvalidConfig, dtls.poll(1, 0, 51, 1, &poll));
    try std.testing.expectError(error.InvalidConfig, dtls.poll(1, 0, 0, 0, &poll));
    try std.testing.expectError(error.InvalidConfig, dtls.poll(1, 0, 0, 9, &poll));
    try std.testing.expectError(error.InvalidConfig, dtls.close(1, 0));
    try std.testing.expectError(error.InvalidConfig, dtls.close(1, 60_001));

    // No listener exists at this path: valid requests fail as transport
    // outages rather than being misreported as local configuration errors.
    try std.testing.expectError(error.Transport, dtls.open(valid, &session_id));
    try std.testing.expectError(error.Transport, dtls.send(1, "x", 1_000));
    try std.testing.expectError(error.Transport, dtls.poll(1, 0, 0, 1, &poll));
    try std.testing.expectError(error.Transport, dtls.close(1, 1_000));
    var certificate: h.DtlsCertificate = undefined;
    try std.testing.expectError(error.Transport, dtls.mintCertificate(&certificate));
    try std.testing.expect(client.socket_unavailable);
}

test "dtls v2 decodes every close reason and releases live buffers on deinit" {
    var home = TestHome.init();
    defer home.deinit();
    const socket = try DeviceTransportServer.path(&home);
    const reasons = [_]struct { text: []const u8, value: h.DtlsCloseReason }{
        .{ .text = "peer", .value = .peer },
        .{ .text = "timeout", .value = .timeout },
        .{ .text = "transport", .value = .transport },
        .{ .text = "idle", .value = .idle },
        .{ .text = "overflow", .value = .overflow },
        .{ .text = "service_shutdown", .value = .service_shutdown },
    };
    var exchanges: [reasons.len + 1]DeviceTransportServer.Exchange = undefined;
    for (reasons, 0..) |reason, index| {
        exchanges[index] = .{ .reply = try std.fmt.allocPrint(home.arena.allocator(), "{{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"events\":[],\"latest_seq\":0,\"gap\":null,\"close_reason\":\"{s}\"}}", .{reason.text}) };
    }
    exchanges[reasons.len] = .{ .reply = "{\"v\":2,\"request_id\":1,\"protocol\":\"dtls\",\"ok\":true,\"certificate_pem_b64\":\"Q0VSVA==\",\"private_key_pem_b64\":\"S0VZ\"}" };
    var server: DeviceTransportServer = undefined;
    try server.start(socket, &exchanges);
    defer server.deinit();
    for (reasons) |reason| {
        var client = try runtime.TransportClient.init(std.testing.allocator, socket);
        defer client.deinit();
        var result: h.DtlsPollResult = .{};
        try client.dtlsTransport().poll(1, 0, 0, 1, &result);
        try std.testing.expectEqual(reason.value, result.close_reason.?);
    }
    {
        var client = try runtime.TransportClient.init(std.testing.allocator, socket);
        defer client.deinit();
        var certificate: h.DtlsCertificate = undefined;
        try client.dtlsTransport().mintCertificate(&certificate);
        try std.testing.expectEqualStrings("CERT", certificate.certificate_pem);
        try std.testing.expectEqual(@as(usize, 2), client.dtls_buffers.items.len);
        // No subsequent DTLS call: deinit must zero and free both live buffers.
    }
    try server.finish();
}

test "smartthings setup and instance destinations are scoped to vendor UDP ports" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const rt = try home.start();
    defer rt.deinit();
    const interface = rt.discovery_interfaces[0].name;
    try std.testing.expectEqual(@as(u16, 49154), runtime.integrationDefaultPort("smartthings"));

    for ([_]u16{ 49152, 49154, 49160, 5684 }) |port| {
        try rt.validateConfiguredDestination("smartthings", "192.0.2.50", port);
        try rt.validateSetupDestinationForIntegration("smartthings", interface, "192.0.2.50", port);
        try rt.discovery_engine.validateDestinationForIntegration("smartthings", .{
            .protocol = .vendor_udp,
            .interface = interface,
            .address = "192.0.2.50",
            .port = port,
        });
    }
    for ([_]u16{ 80, 443, 49151, 49161 }) |port| {
        try std.testing.expectError(error.InvalidConfig, rt.validateConfiguredDestination("smartthings", "192.0.2.50", port));
        try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration("smartthings", interface, "192.0.2.50", port));
    }
    try rt.validateConfiguredDestination("smartthings", "smartthings.local", 49154);
    try rt.validateSetupDestinationForIntegration("smartthings", interface, "smartthings.local", 49154);
    try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration("smartthings", interface, "http://192.0.2.50", 49154));
    try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration("smartthings", interface, "localhost", 49154));
    try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration("smartthings", interface, "example.com", 49154));
    try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration("smartthings", interface, "8.8.8.8", 49154));
    try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration("smartthings", "wlan0", "192.0.2.50", 49154));

    // Existing integrations retain their original HTTP/HTTPS policy and do
    // not inherit the SmartThings vendor-UDP allowance.
    try rt.validateConfiguredDestination("shelly", "192.0.2.50", 80);
    try rt.validateConfiguredDestination("hue", "192.0.2.50", 443);
    try rt.validateConfiguredDestination("somfy", "192.0.2.50", 8443);
    try rt.validateSetupDestinationForIntegration("shelly", interface, "192.0.2.50", 80);
    try std.testing.expectError(error.InvalidConfig, rt.validateConfiguredDestination("shelly", "192.0.2.50", 49154));
    try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration("shelly", interface, "192.0.2.50", 49154));
    try std.testing.expectError(error.ProtocolNotAllowed, rt.discovery_engine.validateDestinationForIntegration("shelly", .{
        .protocol = .vendor_udp,
        .interface = interface,
        .address = "192.0.2.50",
        .port = 49154,
    }));
}

test "UniFi Protect retries a full event window after queue pressure without repeating admitted edges" {
    const Feed = struct {
        const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        events: []const u8 = "[]",

        fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const body: []const u8 = if (std.mem.eql(u8, request.key, "GET /proxy/protect/api/bootstrap"))
                \\{"nvr":{"id":"recorder"},"cameras":[{"id":"front","state":"CONNECTED","isConnected":true}]}
            else if (std.mem.eql(u8, request.key, "GET /proxy/protect/api/events?limit=100&orderDirection=DESC"))
                self.events
            else
                return error.Unsupported;
            response.* = .{ .status = 200, .body = body, .verified_peer_id = "sha256:" ++ pin };
        }

        fn secret(_: *anyopaque, ref: h.SecretRef) h.DriverError![]const u8 {
            if (!std.mem.eql(u8, ref.scope, "unifi_protect") or !std.mem.eql(u8, ref.key, "api_key")) return error.Unauthorized;
            return "synthetic-protect-key";
        }

        fn refresh(engine: *core.Engine, instance: h.PublicId, driver: *release_registry.AnyDriver) h.DriverError!void {
            var binding = engine.driverSink(instance);
            var sink = binding.sink();
            try release_registry.refresh(driver, &sink);
        }
    };
    var feed = Feed{};
    var harness: AdapterHarness = .{};
    harness.init(std.testing.allocator);
    harness.context.transport = .{ .ptr = &feed, .send_fn = Feed.send };
    harness.context.secrets = .{ .ptr = &feed, .get_fn = Feed.secret };
    var driver = release_registry.AnyDriver{ .none = {} };
    defer release_registry.deinitDriver(&driver);
    try release_registry.initDriver(release_registry.driverIndex("unifi_protect").?, &harness.context, .{
        .integration_id = "unifi_protect",
        .external_id = "recorder",
        .endpoint = "192.0.2.30",
        .settings = "{\"certificate_sha256\":\"" ++ Feed.pin ++ "\"}",
        .secret = .{ .scope = "unifi_protect", .key = "api_key" },
    }, &driver);

    // One camera reports three measurements, leaving room for just one edge.
    var engine = core.Engine.init(std.testing.allocator, .{ .max_observations = 4 }, .{});
    defer engine.deinit();
    const instance = try engine.state.ensureInstance("unifi_protect", "recorder", "Recorder");
    var tx = try engine.state.beginInventory(instance);
    defer tx.deinit();
    var inventory = tx.inventory();
    try release_registry.enumerate(&driver, &inventory);
    try tx.commit();
    const motion = engine.state.resolveKey(instance, .{ .external_device = "camera:front", .endpoint = "motion", .kind = .event }).?;
    const ring = engine.state.resolveKey(instance, .{ .external_device = "camera:front", .endpoint = "doorbell", .kind = .event }).?;
    try engine.registerRule(@splat(1), &.{ motion, ring }, null, null);
    try Feed.refresh(&engine, instance, &driver);
    try engine.pump();

    feed.events =
        \\[{"id":"ring-1","type":"ring","camera":"front","start":200},
        \\ {"id":"motion-1","type":"motion","camera":"front","start":100}]
    ;
    try std.testing.expectError(error.Busy, Feed.refresh(&engine, instance, &driver));
    try engine.pump();
    try std.testing.expectEqual(@as(u64, 1), engine.state.capabilityById(motion).?.state.revision);
    try std.testing.expectEqual(@as(u64, 0), engine.state.capabilityById(ring).?.state.revision);
    try Feed.refresh(&engine, instance, &driver);
    try engine.pump();
    try std.testing.expectEqual(@as(u64, 1), engine.state.capabilityById(motion).?.state.revision);
    try std.testing.expectEqual(@as(u64, 1), engine.state.capabilityById(ring).?.state.revision);
    try std.testing.expectEqual(@as(usize, 2), engine.rules.cause_log.items.len);
    for (engine.rules.cause_log.items, [_][]const u8{ "motion-1", "ring-1" }) |cause, id| {
        var fingerprint: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(id, &fingerprint, .{});
        try std.testing.expectEqual(fingerprint, cause.vendor_event_fingerprint.?);
    }

    // After commit, the same vendor ID can legitimately advance to its end.
    feed.events =
        \\[{"id":"motion-1","type":"motion","camera":"front","start":100,"end":300}]
    ;
    try Feed.refresh(&engine, instance, &driver);
    try engine.pump();
    try std.testing.expectEqual(@as(u64, 2), engine.state.capabilityById(motion).?.state.revision);
}

const GatewayFixture = struct {
    const header = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n";
    const original = header ++
        "eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" ++
        "lan0\t00000000\t014DA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
    const moved = header ++ "lan0\t00000000\t024DA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
    const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const key = "synthetic-network-key";
    const fields = .{ .api_key = key, .certificate_sha256 = pin };
    const list = .{ .action = "candidates", .candidates = @as([]const ipc.Candidate, &.{}) };
    const site = "GET /proxy/network/api/s/default/stat/";

    calls: usize = 0,
    wrong_peer: bool = false,
    address: []const u8 = "192.168.77.1",

    fn prepare(home: *TestHome) ![]const u8 {
        try home.prepare();
        home.options.interfaces = &.{"lan0"};
        try writeTestText(home.options.config_path.?, "[]");
        const path = try std.fs.path.join(home.arena.allocator(), &.{ home.options.socket_dir, "routes" });
        try writeTestText(path, original);
        return path;
    }

    fn send(ptr: *anyopaque, req: h.TransportRequest, out: *h.TransportResponse) h.DriverError!void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        const peer = req.tls_peer orelse return error.Unauthorized;
        if (!std.mem.eql(u8, self.address, peer.endpoint) or peer.port != 443 or
            !std.mem.eql(u8, pin, peer.certificate_sha256 orelse "") or
            !std.mem.eql(u8, peer.external_id, "sha256:" ++ pin) or req.body.len != 0) return error.Unauthorized;
        for (req.headers) |field| {
            if (std.mem.eql(u8, field.name, "X-API-KEY") and std.mem.eql(u8, field.value, key)) break;
        } else return error.Unauthorized;
        const body: []const u8 = if (std.mem.eql(u8, req.key, site ++ "device"))
            \\{"data":[{"_id":"gateway-77","mac":"02:11:22:33:44:01","model":"UDM-Pro","type":"udm","state":1,"adopted":true}]}
        else if (std.mem.eql(u8, req.key, site ++ "health"))
            \\{"data":[{"subsystem":"wan","status":"ok"}]}
        else if (std.mem.eql(u8, req.key, site ++ "sta") or std.mem.eql(u8, req.key, site ++ "event?_limit=100&_sort=-time"))
            \\{"data":[]}
        else
            return error.Unsupported;
        out.* = .{ .status = 200, .body = body, .verified_peer_id = if (self.wrong_peer) "other" else peer.external_id };
    }

    fn scan(home: *TestHome, rt: *runtime.Runtime) ![]const ipc.Candidate {
        _ = try home.admin(rt, .discovery, .{ .action = "scan" });
        return (try home.admin(rt, .discovery, list)).discovery.candidates.candidates;
    }

    fn start(home: *TestHome, rt: *runtime.Runtime, id: []const u8) !ipc.Body {
        return home.admin(rt, .setup, .{ .action = "start", .integration = "unifi_network", .candidate_id = id });
    }

    fn submit(home: *TestHome, rt: *runtime.Runtime, form: ipc.SetupBody, values: anytype) !ipc.Body {
        return home.admin(rt, .setup, .{
            .action = "advance",
            .setup_id = form.step.setup_id,
            .step_token = form.step.step.typed_form.step_token,
            .input = .{ .type = "fields", .values = values },
        });
    }
};

test "an expired UniFi form rejects its key, can be dismissed and requires a fresh scan" {
    const F = GatewayFixture;
    var home = TestHome.init();
    defer home.deinit();
    const routes = try F.prepare(&home);
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    rt.gateway_routes_path = routes;
    var peer = F{};
    rt.transport = .{ .ptr = &peer, .send_fn = F.send };
    const form = (try F.start(&home, rt, (try F.scan(&home, rt))[0].id)).setup;
    try home.tick(rt, runtime.setup_idle_timeout_ms + 1);
    const expired = try F.submit(&home, rt, form, F.fields);
    try std.testing.expectEqualStrings("conflict", expired.@"error".code);
    try std.testing.expectEqual(0, peer.calls);
    const cancel = .{ .action = "cancel", .setup_id = form.step.setup_id };
    const cancelled = try home.admin(rt, .setup, cancel);
    try std.testing.expectEqualStrings(form.step.setup_id, cancelled.setup.cancel.setup_id);
    const fresh = (try F.start(&home, rt, (try F.scan(&home, rt))[0].id)).setup;
    try std.testing.expect(!std.mem.eql(u8, form.step.setup_id, fresh.step.setup_id));
    _ = try home.admin(rt, .setup, cancel);
    try std.testing.expectEqual(0, peer.calls);
    const result = try F.submit(&home, rt, fresh, F.fields);
    try std.testing.expect(result.setup.step.step == .completion);
}

test "a LAN scan proposes only an approved gateway; a pinned owner read supplies its permanent identity" {
    const F = GatewayFixture;
    var home = TestHome.init();
    defer home.deinit();
    const routes = try F.prepare(&home);
    const alloc = home.arena.allocator();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    rt.gateway_routes_path = routes;
    var peer = F{};
    rt.transport = .{ .ptr = &peer, .send_fn = F.send };
    const found = try F.scan(&home, rt);
    try std.testing.expectEqual(1, found.len);
    try std.testing.expectEqualStrings("unifi_network", found[0].integration);
    try std.testing.expectEqualStrings("lan0", found[0].interface.?);
    try std.testing.expectEqualStrings(peer.address, found[0].addresses[0]);
    try std.testing.expectEqualStrings(found[0].id, (try F.scan(&home, rt))[0].id);
    const start = (try F.start(&home, rt, found[0].id)).setup;
    try std.testing.expectEqual(2, start.step.step.typed_form.fields.len);
    try std.testing.expect((try F.start(&home, rt, found[0].id)) == .@"error");
    const forged = try F.submit(&home, rt, start, .{ .host = "192.168.77.2", .api_key = F.key, .certificate_sha256 = F.pin });
    try std.testing.expect(forged == .@"error");
    try std.testing.expectEqual(0, peer.calls);

    peer.wrong_peer = true;
    const rejected = (try F.submit(&home, rt, start, F.fields)).setup.step.step.recoverable_failure;
    try std.testing.expectEqual(1, peer.calls);
    try std.testing.expectEqual(0, try dbCount(rt, "SELECT count(*) FROM instances;"));
    try std.testing.expect(std.mem.find(u8, try readTestText(alloc, home.options.secret_store_path.?), F.key) == null);
    peer.wrong_peer = false;
    const retry = (try home.admin(rt, .setup, .{
        .action = "advance",
        .setup_id = start.step.setup_id,
        .step_token = rejected.step_token,
        .input = .{ .type = "retry" },
    })).setup;
    const paired = (try F.submit(&home, rt, retry, F.fields)).setup.step.step.completion;
    const expected = core.state.instanceId("unifi_network", "gateway-77");
    try std.testing.expect(runtime.decodePublicId(paired.instance_id).?.eql(expected));
    const config = (try dbTextAlloc(rt, alloc, "SELECT config_json FROM instances WHERE integration='unifi_network';")).?;
    try std.testing.expect(std.mem.find(u8, config, F.key) == null);
    try std.testing.expect(std.mem.find(u8, config, peer.address) != null);
    try std.testing.expect(std.mem.find(u8, try readTestText(alloc, home.options.secret_store_path.?), "unifi_network:api_key-") != null);
    const wan = rt.engine.state.resolveKey(expected, .{ .external_device = "device:021122334401", .endpoint = "main", .kind = .wan_status }).?;
    try std.testing.expectEqualStrings("up", rt.engine.state.capabilityById(wan).?.state.reported.?.symbol);
    try std.testing.expect((try F.submit(&home, rt, retry, F.fields)) == .@"error");
    try home.tick(rt, 31_000);
    try std.testing.expectEqual(0, (try F.scan(&home, rt)).len);
    try std.testing.expect((try F.start(&home, rt, found[0].id)) == .@"error");
}

test "changed default routes invalidate the displayed choice and open UniFi form before any key is sent" {
    const F = GatewayFixture;
    var home = TestHome.init();
    defer home.deinit();
    const routes = try F.prepare(&home);
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    rt.gateway_routes_path = routes;
    var peer = F{};
    rt.transport = .{ .ptr = &peer, .send_fn = F.send };
    const old = (try F.scan(&home, rt))[0];
    const form = (try F.start(&home, rt, old.id)).setup;
    try writeTestText(routes, F.moved);
    const rejected = try F.submit(&home, rt, form, F.fields);
    try std.testing.expect(rejected.setup.step.step == .recoverable_failure);
    try std.testing.expect(std.mem.find(u8, rejected.setup.step.step.recoverable_failure.message, "scan again") != null);
    _ = try home.admin(rt, .setup, .{ .action = "cancel", .setup_id = form.step.setup_id });
    try home.tick(rt, 31_000);
    const fresh = try F.scan(&home, rt);
    try std.testing.expectEqual(1, fresh.len);
    try std.testing.expectEqualStrings("192.168.77.2", fresh[0].addresses[0]);
    try std.testing.expect(!std.mem.eql(u8, old.id, fresh[0].id));
    try std.testing.expect((try F.start(&home, rt, old.id)) == .@"error");
    try home.tick(rt, 35_000);
    const late = (try F.start(&home, rt, fresh[0].id)).setup;
    try home.tick(rt, 332_000);
    try std.testing.expect((try F.submit(&home, rt, late, F.fields)).setup.step.step == .recoverable_failure);
    _ = try home.admin(rt, .setup, .{ .action = "cancel", .setup_id = late.step.setup_id });
    const expired = (try home.admin(rt, .discovery, F.list)).discovery.candidates.candidates;
    try std.testing.expectEqual(0, expired.len);
    const renewed = (try F.scan(&home, rt))[0];
    try writeTestText(routes, F.header);
    try std.testing.expect((try F.start(&home, rt, renewed.id)) == .@"error");
    try home.tick(rt, 363_000);
    try std.testing.expectEqual(0, (try F.scan(&home, rt)).len);
    try std.testing.expect((try F.start(&home, rt, fresh[0].id)) == .@"error");
    try std.testing.expectEqual(0, peer.calls);
    try std.testing.expectEqual(0, try dbCount(rt, "SELECT count(*) FROM instances;"));
}

test "manual UniFi setup suppresses the same gateway before and after restart but does not follow a moved route" {
    const F = GatewayFixture;
    var home = TestHome.init();
    defer home.deinit();
    const routes = try F.prepare(&home);
    {
        const rt = try home.start();
        defer rt.deinit();
        try rt.startServer();
        rt.gateway_routes_path = routes;
        var peer = F{};
        rt.transport = .{ .ptr = &peer, .send_fn = F.send };
        const manual = (try F.start(&home, rt, "manual")).setup;
        const result = try F.submit(&home, rt, manual, .{ .host = peer.address, .api_key = F.key, .certificate_sha256 = F.pin });
        try std.testing.expect(result.setup.step.step == .completion);
        try std.testing.expectEqual(0, (try F.scan(&home, rt)).len);
    }
    const restarted = try home.start();
    defer restarted.deinit();
    try restarted.startServer();
    restarted.gateway_routes_path = routes;
    var peer = F{ .address = "192.168.77.2" };
    restarted.transport = .{ .ptr = &peer, .send_fn = F.send };
    try std.testing.expectEqual(0, (try F.scan(&home, restarted)).len);
    try writeTestText(routes, F.moved);
    try home.tick(restarted, 31_000);
    const new = (try F.scan(&home, restarted))[0];
    const reviewed = (try F.start(&home, restarted, new.id)).setup;
    try std.testing.expectEqual(0, peer.calls);
    const duplicate = try F.submit(&home, restarted, reviewed, F.fields);
    try std.testing.expectEqualStrings("Device is already configured.", duplicate.setup.step.step.recoverable_failure.message);
    try std.testing.expectEqual(1, try dbCount(restarted, "SELECT count(*) FROM instances WHERE json_extract(config_json, '$.endpoint') = '192.168.77.1';"));
}

test "unifi setup and instance destinations accept manual local hostnames on TLS ports only" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    try writeTestText(home.options.config_path.?, "[]");
    const rt = try home.start();
    defer rt.deinit();
    const interface = rt.discovery_interfaces[0].name;

    for ([_][]const u8{ "unifi_network", "unifi_protect" }) |integration| {
        for ([_]u16{ 443, 8443 }) |port| {
            try rt.validateConfiguredDestination(integration, "192.0.2.50", port);
            try rt.validateSetupDestinationForIntegration(integration, interface, "192.0.2.50", port);
            try rt.validateConfiguredDestination(integration, "unifi.local", port);
            try rt.validateSetupDestinationForIntegration(integration, interface, "unifi.local", port);
        }
        for ([_]u16{ 80, 8080, 49154 }) |port| {
            try std.testing.expectError(error.InvalidConfig, rt.validateConfiguredDestination(integration, "192.0.2.50", port));
            try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration(integration, interface, "192.0.2.50", port));
        }
        for ([_][]const u8{ "127.0.0.1", "localhost", "8.8.8.8", "example.com", "https://192.0.2.50" }) |endpoint| {
            try std.testing.expectError(error.InvalidConfig, rt.validateConfiguredDestination(integration, endpoint, 443));
            try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration(integration, interface, endpoint, 443));
        }
        try std.testing.expectError(error.DestinationRejected, rt.validateSetupDestinationForIntegration(integration, "wlan0", "192.0.2.50", 443));
    }
}

const PolledSnapshot = struct {
    cursor: u64,
    part: ipc.SnapshotPart,

    fn parseCursor(field: ?[]const u8) !u64 {
        const digits = field orelse return error.MissingCursor;
        for (digits) |digit| try std.testing.expect(std.ascii.isDigit(digit));
        const cursor = try std.fmt.parseInt(u64, digits, 10);
        try std.testing.expect(cursor > 0);
        return cursor;
    }

    fn request(home: *TestHome, rt: *runtime.Runtime, epoch: []const u8, cursor: u64, expected: enum { full, same, delta }) !PolledSnapshot {
        const reply = try home.exchange(rt, try std.fmt.allocPrint(home.arena.allocator(),
            \\{{"v":1,"kind":"snapshot","request_id":"poll","body":{{"snapshot_id":"poll:{d}","part":1,"final":true,"epoch":"{s}","revision":"0","areas":[],"devices":[],"descriptors":[],"observations":[]}}}}
        , .{ cursor, epoch }));
        try std.testing.expect(reply.body == .snapshot);
        const part = reply.body.snapshot;
        try std.testing.expect(part.part == 1 and part.final);
        try std.testing.expectEqualStrings(rt.epoch, part.epoch);
        var fields = std.mem.splitScalar(u8, part.snapshot_id, ':');
        try std.testing.expectEqualStrings(@tagName(expected), fields.next().?);
        if (expected == .delta) try std.testing.expectEqual(cursor, try parseCursor(fields.next()));
        const next = try parseCursor(fields.next());
        try std.testing.expect(fields.next() == null);
        if (expected == .full) {
            // Legacy requests still receive the complete projection, even while polling.
            const legacy = try home.snapshot(rt);
            inline for (.{ "areas", "devices", "descriptors", "observations" }) |field| {
                try std.testing.expectEqualDeep(@field(legacy, field), @field(part, field));
            }
        } else {
            try std.testing.expect(part.areas.len == 0 and part.devices.len == 0 and part.descriptors.len == 0);
            if (expected == .same) {
                try std.testing.expectEqual(cursor, next);
                try std.testing.expectEqual(@as(usize, 0), part.observations.len);
            } else try std.testing.expect(next > cursor);
        }
        return .{ .cursor = next, .part = part };
    }

    fn singleChange(self: PolledSnapshot, cap: *const core.state.Capability) !ipc.Observation {
        try std.testing.expectEqual(@as(usize, 1), self.part.observations.len);
        const row = self.part.observations[0];
        try std.testing.expectEqualStrings(&std.fmt.bytesToHex(cap.id.bytes, .lower), row.target);
        try std.testing.expectEqualStrings(&std.fmt.bytesToHex(cap.device_id.bytes, .lower), row.device_id);
        try std.testing.expectEqual(cap.state.revision, row.revision);
        return row;
    }
};

test "IPC snapshot polls skip unchanged rows and return non-max revisions and pending commands" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    const lux = findRuntimeCapabilityByEndpoint(rt, "lux-1", .illuminance).?;
    const motion = findRuntimeCapabilityByEndpoint(rt, "motion-1", .motion).?;
    const power = findRuntimeCapabilityByEndpoint(rt, "lamp-1", .power).?;
    // Keep a different target ahead of motion even after its next report.
    _ = try rt.engine.observe(lux.id, .{ .integer = 70 }, .confirmed, stage3_utc_base + 1, .driver);
    try home.tick(rt, 1);
    _ = try rt.engine.observe(lux.id, .{ .integer = 71 }, .confirmed, stage3_utc_base + 2, .driver);
    try home.tick(rt, 2);
    const initial = try PolledSnapshot.request(&home, rt, "local", 0, .full);
    try std.testing.expect(initial.part.observations.len > 1);
    const epoch = initial.part.epoch;
    _ = try PolledSnapshot.request(&home, rt, epoch, initial.cursor, .same);

    _ = try rt.engine.observe(motion.id, .{ .boolean = true }, .confirmed, stage3_utc_base + 3, .driver);
    try home.tick(rt, 3);
    try std.testing.expect(motion.state.revision < lux.state.revision);
    const changed = try PolledSnapshot.request(&home, rt, epoch, initial.cursor, .delta);
    const report = try changed.singleChange(motion);
    try std.testing.expect(report.value.boolean);
    try std.testing.expectEqual(stage3_utc_base + 3, report.observed_utc_ms);
    _ = try PolledSnapshot.request(&home, rt, epoch, changed.cursor, .same);

    // Before dispatch, only desired and pending change; reported revision does not.
    const revision = power.state.revision;
    const command = core.CommandRequest.absolute(core.Actor.localOwner(), @splat(1), power.id, .{ .boolean = true }, revision, rt.clock_view.mono_ms + 10_000);
    try std.testing.expectEqual(core.CommandStatus.accepted, (try rt.engine.submitCommand(command)).status);
    const pending = try PolledSnapshot.request(&home, rt, epoch, changed.cursor, .delta);
    const intent = try pending.singleChange(power);
    try std.testing.expectEqual(revision, intent.revision);
    try std.testing.expect(!intent.value.boolean and intent.desired.?.boolean);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(command.command_id, .lower), intent.pending_command_id.?);

    const stale = try PolledSnapshot.request(&home, rt, epoch, changed.cursor, .full);
    try std.testing.expect(stale.cursor >= pending.cursor);
    const reboot = try PolledSnapshot.request(&home, rt, "previous-boot", stale.cursor, .full);
    try std.testing.expect(reboot.cursor >= stale.cursor);
    _ = try PolledSnapshot.request(&home, rt, reboot.part.epoch, reboot.cursor, .same);
}

test "IPC snapshot polls replace topology on rename, inventory removal and availability changes" {
    var home = TestHome.init();
    defer home.deinit();
    try home.prepare();
    home.options.reconcile_interval_ms = 100;
    const rt = try home.start();
    defer rt.deinit();
    try rt.startServer();
    _ = try rt.engine.state.ensureArea("hall", null, "Hall");
    const initial = try PolledSnapshot.request(&home, rt, "local", 0, .full);
    const epoch = initial.part.epoch;
    _ = try rt.engine.state.ensureArea("hall", null, "Entry");
    const renamed = try PolledSnapshot.request(&home, rt, epoch, initial.cursor, .full);
    try std.testing.expect(renamed.cursor > initial.cursor);
    try std.testing.expectEqualStrings("Entry", renamed.part.areas[0].name);

    const removed = findRuntimeCapabilityByEndpoint(rt, "motion-1", .motion).?.id;
    try writeTestText(home.options.simulator_state_path.?,
        \\{"version":1,"writes":0,"hue":{"bridge_name":"Stage3 Bridge","lights":[{"id":"lamp-1","device_id":"dev-lamp-1","name":"Hall lamp","on":false,"brightness":50,"mirek":350,"xy":[0.4573,0.41]}],"sensors":[]}}
    );
    try home.tick(rt, 100);
    const pruned = try PolledSnapshot.request(&home, rt, epoch, renamed.cursor, .full);
    try std.testing.expect(pruned.cursor > renamed.cursor);
    inline for (.{ pruned.part.descriptors, pruned.part.observations }) |rows| {
        for (rows) |row| try std.testing.expect(!runtime.decodePublicId(row.target).?.eql(removed));
    }
    try std.testing.expectEqual(@as(usize, 1), pruned.part.devices.len);
    const lamp = pruned.part.devices[0];
    try std.testing.expect(lamp.available);
    rt.setReachable(runtime.decodePublicId(lamp.instance_id).?, false);
    const offline = try PolledSnapshot.request(&home, rt, epoch, pruned.cursor, .full);
    try std.testing.expect(offline.cursor > pruned.cursor);
    try std.testing.expectEqualStrings(lamp.id, offline.part.devices[0].id);
    try std.testing.expect(!offline.part.devices[0].available);
    _ = try PolledSnapshot.request(&home, rt, epoch, offline.cursor, .same);
}
