const std = @import("std");
const h = @import("home");

pub const manifest: h.Manifest = .{
    .id = "duplicate_capability",
    .name = "Duplicate Capability Fixture",
    .link = .local_poll,
    .matches = &.{.{ .mdns = "_duplicate_capability._tcp.local." }},
    .capabilities = &.{ .power, .power },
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
    pub fn execute(self: *Driver, cmd: h.Write) h.DriverError!h.Delivery {
        _ = self;
        _ = cmd;
        return error.Unsupported;
    }
};
