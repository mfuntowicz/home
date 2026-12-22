const std = @import("std");
const h = @import("home");
const clock_mod = @import("clock.zig");
const faults_mod = @import("faults.zig");
const transport_mod = @import("transport.zig");
const secrets_mod = @import("secrets.zig");
const ble_mod = @import("ble.zig");

pub const LogRecord = struct {
    level: h.LogLevel,
    message: []const u8,
};

/// Bundles every host service into one deterministic `home.Context` for
/// driver lifecycle tests: fake clock, bounded scratch, cancellation,
/// redacting logger, keyed transport, scoped secrets, fault injector and a
/// fake BLE service. All backing storage lives at stable addresses.
pub const TestHarness = struct {
    allocator: std.mem.Allocator = undefined,
    scratch_buf: [4096]u8 = undefined,
    scratch: h.Scratch = undefined,
    clock: clock_mod.FakeClock = .{},
    clock_view: h.Clock = .{},
    cancellation: h.Cancellation = .{},
    log_records: std.ArrayList(LogRecord) = .empty,
    redact_buf: [16][]const u8 = undefined,
    logger: h.Logger = .{},
    faults: faults_mod.FaultInjector = .{},
    transport: transport_mod.KeyedTransport = undefined,
    secrets: secrets_mod.KeyedSecrets = undefined,
    ble: ble_mod.FakeBle = undefined,
    context: h.Context = undefined,

    pub fn init(self: *TestHarness, allocator: std.mem.Allocator) void {
        self.allocator = allocator;
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.clock_view = self.clock.snapshot();
        self.transport = transport_mod.KeyedTransport.init(allocator, &self.faults);
        self.secrets = secrets_mod.KeyedSecrets.init(allocator, &self.faults);
        self.ble = ble_mod.FakeBle.init(allocator, &self.faults);
        self.logger = .{
            .context = self,
            .write_fn = logCallback,
            .min_level = .debug,
            .redact_values = &[_][]const u8{},
        };
        self.context = .{
            .allocator = allocator,
            .scratch = &self.scratch,
            .clock = &self.clock_view,
            .cancellation = &self.cancellation,
            .logger = self.logger,
            .transport = self.transport.asTransport(),
            .secrets = self.secrets.asSecrets(),
            .ble = self.ble.asService(),
        };
    }

    pub fn deinit(self: *TestHarness) void {
        for (self.log_records.items) |record| self.allocator.free(record.message);
        self.log_records.deinit(self.allocator);
        self.transport.deinit();
        self.secrets.deinit();
        self.ble.deinit();
    }

    pub fn putSecret(self: *TestHarness, scope: []const u8, key: []const u8, value: []const u8) !void {
        try self.secrets.put(scope, key, value);
        const count = self.secrets.collectValues(&self.redact_buf);
        self.logger.redact_values = self.redact_buf[0..count];
        self.context.logger.redact_values = self.redact_buf[0..count];
    }

    pub fn syncClock(self: *TestHarness) void {
        self.clock_view = self.clock.snapshot();
    }

    pub fn resetScratch(self: *TestHarness) void {
        self.scratch.reset();
    }

    pub fn logCount(self: *const TestHarness) usize {
        return self.log_records.items.len;
    }
};

fn logCallback(ptr: *anyopaque, level: h.LogLevel, message: []const u8) void {
    const self: *TestHarness = @ptrCast(@alignCast(ptr));
    const duped = self.allocator.dupe(u8, message) catch return;
    self.log_records.append(self.allocator, .{ .level = level, .message = duped }) catch self.allocator.free(duped);
}

test "test harness wires context services and redacts logs" {
    const alloc = std.testing.allocator;
    var harness: TestHarness = .{};
    harness.init(alloc);
    defer harness.deinit();

    try harness.putSecret("sample", "token", "super-secret-value");
    harness.logger.info("using token {s}", .{"super-secret-value"});
    try std.testing.expectEqual(@as(usize, 1), harness.logCount());
    const record = harness.log_records.items[0];
    try std.testing.expect(std.mem.find(u8, record.message, "[redacted]") != null);
    try std.testing.expect(std.mem.find(u8, record.message, "super-secret-value") == null);

    // Context clock tracks the fake clock view.
    harness.clock.advance(1000);
    harness.syncClock();
    try std.testing.expectEqual(@as(u64, harness.clock.mono_ms), harness.context.clock.mono_ms);
}
