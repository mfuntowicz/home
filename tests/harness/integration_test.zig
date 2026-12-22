const std = @import("std");
const h = @import("home");
const sample = @import("integration_sample");
const context_mod = @import("context.zig");
const sink_mod = @import("sink.zig");
const flow_mod = @import("flow.zig");
const discovery_mod = @import("discovery.zig");

fn makeDriver(harness: *context_mod.TestHarness, external_id: []const u8) !sample.Driver {
    return sample.Driver.init(&harness.context, .{
        .integration_id = "sample",
        .external_id = external_id,
        .endpoint = "192.0.2.5",
        .secret = .{ .scope = "sample", .key = "token" },
    });
}

fn powerCmd(deadline_mono_ms: u64) h.Write {
    return .{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = "sample-1", .endpoint = "main", .kind = .power },
        .value = .{ .boolean = true },
        .deadline_mono_ms = deadline_mono_ms,
    };
}

test "sample declarations are valid" {
    try std.testing.expectEqualStrings("sample", sample.manifest.id);
    try std.testing.expectEqual(h.Link.local_poll, sample.manifest.link);
    try std.testing.expect(sample.manifest.capabilities.len > 0);
    for (sample.manifest.capabilities) |kind| {
        try h.ensureCanonical(h.descriptor(kind));
    }
}

test "setup flow issues tokens and rejects stale responses" {
    const candidate = h.Candidate{ .advertisement = .{ .instance_name = "sample-abc" } };
    var flow = flow_mod.FakeFlow{};
    flow.init("sample", candidate);

    const start_step = try flow.dispatchSetup(sample, .start);
    try std.testing.expect(start_step == .physical_button);

    var missing_candidate_flow = flow_mod.FakeFlow{};
    missing_candidate_flow.init("sample", .{ .advertisement = .{} });
    const missing_step = try missing_candidate_flow.dispatchSetup(sample, .start);
    try std.testing.expect(missing_step == .failure);
    try std.testing.expect(missing_step.failure.recoverable);

    const stale = h.Input{ .confirmation = .{ .token = std.mem.zeroes([16]u8) } };
    try std.testing.expectError(error.InvalidConfig, flow.dispatchSetup(sample, stale));
    try std.testing.expect(flow.stale_rejections > 0);

    const form_step = try flow.dispatchSetup(sample, .{ .confirmation = .{ .token = flow.current_token.? } });
    try std.testing.expect(form_step == .form);

    const bad_fields = [_]h.FieldValue{
        .{ .id = "host", .value = .{ .host = "" } },
    };
    const fail_step = try flow.dispatchSetup(sample, .{ .fields = .{ .token = flow.current_token.?, .values = &bad_fields } });
    try std.testing.expect(fail_step == .failure);
    try std.testing.expect(fail_step.failure.recoverable);

    const retry_step = try flow.dispatchSetup(sample, .{ .retry = .{ .token = flow.current_token.? } });
    try std.testing.expect(retry_step == .form);

    const good_fields = [_]h.FieldValue{
        .{ .id = "host", .value = .{ .host = "192.0.2.5" } },
        .{ .id = "pairing_code", .value = .{ .pin = "1234" } },
        .{ .id = "api_token", .value = .{ .secret = "tok" } },
        .{ .id = "enable_polling", .value = .{ .boolean = true } },
        .{ .id = "range_mode", .value = .{ .@"enum" = "low" } },
        .{ .id = "device_name", .value = .{ .text = "Kitchen" } },
    };
    const done_step = try flow.dispatchSetup(sample, .{ .fields = .{ .token = flow.current_token.?, .values = &good_fields } });
    try std.testing.expect(done_step == .completion);

    var flow2 = flow_mod.FakeFlow{};
    flow2.init("sample", candidate);
    const cancel_step = try flow2.dispatchSetup(sample, .cancel);
    try std.testing.expect(cancel_step == .failure);
    try std.testing.expect(!cancel_step.failure.recoverable);
}

test "init enforces scoped credential and config" {
    const alloc = std.testing.allocator;
    var harness: context_mod.TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();

    const no_secret = h.InstanceConfig{ .integration_id = "sample", .external_id = "sample-1", .endpoint = "ip", .secret = null };
    try std.testing.expectError(error.InvalidConfig, sample.Driver.init(&harness.context, no_secret));

    const denied = h.InstanceConfig{ .integration_id = "sample", .external_id = "sample-1", .endpoint = "ip", .secret = .{ .scope = "sample", .key = "token" } };
    try std.testing.expectError(error.Unauthorized, sample.Driver.init(&harness.context, denied));

    try harness.putSecret("sample", "token", "tok");
    var driver = try makeDriver(&harness, "sample-1");
    var driver2 = try makeDriver(&harness, "sample-2");
    driver.deinit();
    driver.deinit();
    driver2.deinit();

    const wrong_version = h.InstanceConfig{
        .integration_id = "sample",
        .config_version = 2,
        .external_id = "sample-1",
        .endpoint = "ip",
        .secret = .{ .scope = "sample", .key = "token" },
    };
    try std.testing.expectError(error.InvalidConfig, sample.Driver.init(&harness.context, wrong_version));

    const empty_external = h.InstanceConfig{
        .integration_id = "sample",
        .external_id = "",
        .endpoint = "ip",
        .secret = .{ .scope = "sample", .key = "token" },
    };
    try std.testing.expectError(error.InvalidConfig, sample.Driver.init(&harness.context, empty_external));
}

test "enumerate stages atomically and rollback preserves committed" {
    const alloc = std.testing.allocator;
    var harness: context_mod.TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();
    try harness.putSecret("sample", "token", "tok");
    var driver = try makeDriver(&harness, "sample-1");
    defer driver.deinit();

    var inv = sink_mod.RecordingInventory.init(alloc, sample.manifest.capabilities);
    defer inv.deinit();
    inv.begin();
    var inv_handle = inv.asInventory();
    try driver.enumerate(&inv_handle);
    try inv.commit();
    try std.testing.expect(inv.committed != null);
    try std.testing.expectEqual(@as(usize, 1), inv.committed.?.devices.len);
    try std.testing.expectEqualStrings("sample-1", inv.committed.?.devices[0].external_id);
    try std.testing.expectEqual(sample.manifest.capabilities.len, inv.committed.?.capabilities.len);
    for (inv.committed.?.capabilities, sample.manifest.capabilities) |capability, kind| {
        try std.testing.expectEqual(kind, capability.kind);
        try std.testing.expectEqualStrings("main", capability.endpoint);
        try h.ensureCanonical(capability.descriptor);
    }

    inv.begin();
    var inv_handle2 = inv.asInventory();
    try inv_handle2.device("sample-1", "partial");
    inv.rollback();
    try std.testing.expect(inv.committed != null);
    try std.testing.expectEqual(@as(usize, 1), inv.committed.?.devices.len);
}

test "refresh emits confirmed observations and rejects malformed" {
    const alloc = std.testing.allocator;
    var harness: context_mod.TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();
    try harness.putSecret("sample", "token", "tok");
    var driver = try makeDriver(&harness, "sample-1");
    defer driver.deinit();

    try harness.transport.script("GET state", 200, "power=1\nbrightness=73\ntemperature=215\nbattery=88\n");
    var sink = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 4), sink.observations.items.len);
    try std.testing.expectEqual(h.Kind.brightness, sink.observations.items[1].kind);
    try std.testing.expectEqual(@as(i64, 73), sink.observations.items[1].value.integer);
    try std.testing.expectEqual(h.Quality.confirmed, sink.observations.items[1].quality);
    try std.testing.expectEqual(harness.clock_view.utc_ms, sink.observations.items[1].observed_utc_ms);

    var harness2: context_mod.TestHarness = .{};
    harness2.init(alloc);
    defer harness2.deinit();
    try harness2.putSecret("sample", "token", "tok");
    var driver2 = try makeDriver(&harness2, "sample-1");
    defer driver2.deinit();
    try harness2.transport.script("GET state", 200, "brightness=101\n");
    var sink2 = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink2.deinit();
    var sink2_handle = sink2.asSink();
    try std.testing.expectError(error.InvalidResponse, driver2.refresh(&sink2_handle));
    try std.testing.expectEqual(@as(usize, 0), sink2.observations.items.len);

    var harness3: context_mod.TestHarness = .{};
    harness3.init(alloc);
    defer harness3.deinit();
    try harness3.putSecret("sample", "token", "tok");
    var driver3 = try makeDriver(&harness3, "sample-1");
    defer driver3.deinit();
    harness3.faults.add(.transport_send, "GET state", error.Timeout);
    var sink3 = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink3.deinit();
    var sink3_handle = sink3.asSink();
    try std.testing.expectError(error.Timeout, driver3.refresh(&sink3_handle));
    try std.testing.expectEqual(@as(usize, 0), sink3.observations.items.len);

    // After one failed transport call the next refresh recovers normally.
    try harness3.transport.script("GET state", 200, "power=0\n");
    try driver3.refresh(&sink3_handle);
    try std.testing.expectEqual(@as(usize, 1), sink3.observations.items.len);
    try std.testing.expectEqual(false, sink3.observations.items[0].value.boolean);
    // The injected fault occurs before the transport records the request.
    try std.testing.expectEqual(@as(usize, 1), harness3.transport.requestCount());
}

test "cancellation aborts active driver calls without transport I/O" {
    const alloc = std.testing.allocator;
    var harness: context_mod.TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();
    try harness.putSecret("sample", "token", "tok");
    var driver = try makeDriver(&harness, "sample-1");
    defer driver.deinit();

    var sink = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    var inventory = sink_mod.RecordingInventory.init(alloc, sample.manifest.capabilities);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, driver.refresh(&sink_handle));
    try std.testing.expectError(error.Cancelled, driver.poll(&sink_handle, 50));
    try std.testing.expectError(error.Cancelled, driver.execute(powerCmd(harness.clock_view.mono_ms + 5000)));
    try std.testing.expectError(error.Cancelled, driver.enumerate(&inventory_handle));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    try std.testing.expect(inventory.committed == null);

    harness.cancellation.reset();
    harness.syncClock();
    try harness.transport.script("GET state", 200, "power=1\n");
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
}

test "poll respects budget and emits button events" {
    const alloc = std.testing.allocator;
    var harness: context_mod.TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();
    try harness.putSecret("sample", "token", "tok");
    var driver = try makeDriver(&harness, "sample-1");
    defer driver.deinit();

    var sink = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    try driver.poll(&sink_handle, 0);
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());

    try harness.transport.script("poll", 200, "button=press-42\n");
    try driver.poll(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    try std.testing.expectEqualStrings("press-42", sink.events.items[0].vendor_event_id);
    try std.testing.expectEqual(@as(u32, 50), harness.transport.lastRequest().?.timeout_ms);

    try harness.transport.script("poll", 200, "button=");
    try std.testing.expectError(error.InvalidResponse, driver.poll(&sink_handle, 50));
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
}

test "execute submits rejects and marks timeouts uncertain" {
    const alloc = std.testing.allocator;
    var harness: context_mod.TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();
    try harness.putSecret("sample", "token", "tok");
    var driver = try makeDriver(&harness, "sample-1");
    defer driver.deinit();
    const mono = harness.clock_view.mono_ms;

    try harness.transport.script("SET power", 200, "");
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(powerCmd(mono + 5000)));
    try std.testing.expectEqualStrings("SET power", harness.transport.lastRequest().?.key);

    try harness.transport.script("SET brightness", 403, "");
    const bcmd = h.Write{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = "sample-1", .endpoint = "main", .kind = .brightness },
        .value = .{ .integer = 73 },
        .deadline_mono_ms = mono + 5000,
    };
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(bcmd));

    const before = harness.transport.requestCount();
    const ucmd = h.Write{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = "sample-1", .endpoint = "main", .kind = .temperature },
        .value = .{ .integer = 215 },
        .deadline_mono_ms = mono + 5000,
    };
    try std.testing.expectError(error.Unsupported, driver.execute(ucmd));
    try std.testing.expectEqual(before, harness.transport.requestCount());

    const icmd = h.Write{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = "sample-1", .endpoint = "main", .kind = .power },
        .value = .{ .integer = 1 },
        .deadline_mono_ms = mono + 5000,
    };
    try std.testing.expectError(error.InvalidConfig, driver.execute(icmd));
    try std.testing.expectEqual(before, harness.transport.requestCount());

    try harness.transport.scriptError("SET power", error.Timeout);
    const before2 = harness.transport.requestCount();
    try std.testing.expectEqual(h.Delivery.uncertain, try driver.execute(powerCmd(mono + 5000)));
    try std.testing.expectEqual(before2 + 1, harness.transport.requestCount());

    try std.testing.expectError(error.Timeout, driver.execute(powerCmd(mono - 1)));
    try std.testing.expectError(error.Timeout, driver.execute(powerCmd(mono)));
    try std.testing.expectEqual(before2 + 1, harness.transport.requestCount());

    const wrong_device = powerCmd(mono + 5000);
    var wrong_device_cmd = wrong_device;
    wrong_device_cmd.key.external_device = "other-device";
    try std.testing.expectError(error.Unsupported, driver.execute(wrong_device_cmd));
    var wrong_endpoint_cmd = wrong_device;
    wrong_endpoint_cmd.key.endpoint = "other-endpoint";
    try std.testing.expectError(error.Unsupported, driver.execute(wrong_endpoint_cmd));
    try std.testing.expectEqual(before2 + 1, harness.transport.requestCount());

    // A request timeout is capped by the remaining command lifetime.
    try harness.transport.script("SET power", 200, "");
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(powerCmd(mono + 123)));
    try std.testing.expectEqual(@as(u32, 123), harness.transport.lastRequest().?.timeout_ms);

    // After a transport timeout, a later explicit command can be submitted.
    try harness.transport.script("SET power", 200, "");
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(powerCmd(mono + 5000)));
    try std.testing.expectEqual(@as(u32, 3000), harness.transport.lastRequest().?.timeout_ms);
}

test "BLE hooks map battery service" {
    const alloc = std.testing.allocator;
    var harness: context_mod.TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();
    try harness.putSecret("sample", "token", "tok");
    var driver = try makeDriver(&harness, "sample-1");
    defer driver.deinit();

    var sink = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    const battery_val = [_]u8{77};
    const gatt = h.GattValue{
        .service_uuid = sample.battery_service_uuid,
        .characteristic_uuid = sample.battery_char_uuid,
        .locator = "loc",
        .value = &battery_val,
        .receipt_mono_ms = 0,
    };
    try driver.onGattValue(gatt, &sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try std.testing.expectEqual(@as(i64, 77), sink.observations.items[0].value.integer);

    var sink2 = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink2.deinit();
    var sink2_handle = sink2.asSink();
    const empty_val = [_]u8{};
    const bad_gatt = h.GattValue{
        .service_uuid = sample.battery_service_uuid,
        .characteristic_uuid = sample.battery_char_uuid,
        .locator = "loc",
        .value = &empty_val,
        .receipt_mono_ms = 0,
    };
    try std.testing.expectError(error.InvalidResponse, driver.onGattValue(bad_gatt, &sink2_handle));
    try std.testing.expectEqual(@as(usize, 0), sink2.observations.items.len);

    var sink3 = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink3.deinit();
    var sink3_handle = sink3.asSink();
    const mfr_data = [_]u8{64};
    const ad = h.BleReport{
        .address = "aa",
        .manufacturer_records = &.{.{ .company_id = 0x1234, .data = &mfr_data }},
        .last_seen_mono_ms = 0,
    };
    try driver.onAdvertisement(ad, &sink3_handle);
    try std.testing.expectEqual(@as(usize, 1), sink3.observations.items.len);
    try std.testing.expectEqual(@as(i64, 64), sink3.observations.items[0].value.integer);

    var sink4 = sink_mod.RecordingSink.init(alloc, sample.manifest.capabilities);
    defer sink4.deinit();
    var sink4_handle = sink4.asSink();
    const empty_data = [_]u8{};
    try std.testing.expectError(error.InvalidResponse, driver.onAdvertisement(.{
        .address = "aa",
        .manufacturer_records = &.{.{ .company_id = 0x1234, .data = &empty_data }},
        .last_seen_mono_ms = 0,
    }, &sink4_handle));
    try std.testing.expectEqual(@as(usize, 0), sink4.observations.items.len);
}

test "identify and discover" {
    const alloc = std.testing.allocator;
    const hint = sample.identify(.{ .service_type = "_sample._tcp.local.", .instance_name = "sample-1" });
    try std.testing.expect(hint != null);
    try std.testing.expectEqualStrings("sample-1", hint.?.external_id.?);
    try std.testing.expect(sample.identify(.{ .service_type = "_other._tcp.local.", .instance_name = "x" }) == null);

    var harness: context_mod.TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();
    var cancel = h.Cancellation{};
    var recorder = discovery_mod.RecordingDiscovery.init(alloc);
    defer recorder.deinit();
    const interfaces = [_]h.Interface{.{ .name = "wlan0" }};
    var ctx = h.DiscoveryContext{
        .allocator = alloc,
        .clock = harness.clock.snapshot(),
        .cancellation = &cancel,
        .deadline_mono_ms = harness.clock.mono_ms + 5000,
        .interfaces = &interfaces,
        .limits = .{},
        .transport = harness.transport.asTransport(),
        .sink = recorder.asSink(),
    };
    try sample.discover(&ctx);
    try std.testing.expectEqual(@as(usize, 1), recorder.candidates.items.len);
    try std.testing.expectEqualStrings("sample-discovery", recorder.candidates.items[0].instance_name);

    // Repeated announcements are deterministic; the host deduplicates them.
    try sample.discover(&ctx);
    try std.testing.expectEqual(@as(usize, 2), recorder.candidates.items.len);
    try std.testing.expectEqualStrings("sample-discovery", recorder.candidates.items[1].instance_name);

    var empty_ctx = ctx;
    empty_ctx.interfaces = &[_]h.Interface{};
    try sample.discover(&empty_ctx);
    try std.testing.expectEqual(@as(usize, 2), recorder.candidates.items.len);

    cancel.cancel();
    try std.testing.expectError(error.Cancelled, sample.discover(&ctx));
}
