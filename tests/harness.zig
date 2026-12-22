const std = @import("std");

comptime {
    _ = @import("harness/registry_test.zig");
    _ = @import("harness/registry_content_test.zig");
    _ = @import("harness/state_test.zig");
    _ = @import("harness/catalog_test.zig");
    _ = @import("harness/clock.zig");
    _ = @import("harness/faults.zig");
    _ = @import("harness/transport.zig");
    _ = @import("harness/secrets.zig");
    _ = @import("harness/sink.zig");
    _ = @import("harness/discovery.zig");
    _ = @import("harness/ble.zig");
    _ = @import("harness/flow.zig");
    _ = @import("harness/context.zig");
    _ = @import("harness/integration_test.zig");
}

test "harness root compiles" {
    try std.testing.expect(true);
}
