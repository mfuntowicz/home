const std = @import("std");
const h = @import("home");

pub const manifest: h.Manifest = .{
    .id = "missing_execute",
    .name = "Missing Execute Fixture",
    .link = .local_poll,
    .matches = &.{.{ .mdns = "_missing_execute._tcp.local." }},
    .capabilities = &.{.power},
};

pub const Driver = struct {
    pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
        _ = flow;
        _ = input;
        return .{ .completion = .{ .token = std.mem.zeroes(h.StepToken) } };
    }
    pub fn init(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Driver {
        _ = ctx;
        _ = config;
        return error.Unsupported;
    }
    pub fn enumerate(self: *Driver, sink: *h.Inventory) h.DriverError!void {
        _ = self;
        _ = sink;
    }
    pub fn refresh(self: *Driver, out: *h.Sink) h.DriverError!void {
        _ = self;
        _ = out;
    }
};
