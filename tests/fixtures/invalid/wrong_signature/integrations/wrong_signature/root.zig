const std = @import("std");
const h = @import("home");

pub const manifest: h.Manifest = .{
    .id = "wrong_signature",
    .name = "Wrong Signature Fixture",
    .link = .local_poll,
    .matches = &.{.{ .mdns = "_wrong_signature._tcp.local." }},
    .capabilities = &.{.motion},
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
    pub fn refresh(self: *Driver, out: *h.Sink, extra: u32) h.DriverError!void {
        _ = self;
        _ = out;
        _ = extra;
    }
};
