const std = @import("std");
const h = @import("home");

fn stepTokenOf(step: h.Step) h.StepToken {
    return switch (step) {
        .information => |s| s.token,
        .physical_button => |s| s.token,
        .form => |s| s.token,
        .selection => |s| s.token,
        .completion => |s| s.token,
        .failure => |s| s.token,
    };
}

/// Fake setup flow: issues unique step tokens, rejects stale responses, and
/// dispatches `Driver.setup` while verifying the returned step carries the
/// token the flow just issued.
pub const FakeFlow = struct {
    flow: h.Flow = undefined,
    next_counter: u64 = 1,
    current_token: ?h.StepToken = null,
    stale_rejections: usize = 0,

    pub fn init(self: *FakeFlow, integration_id: []const u8, candidate: h.Candidate) void {
        self.* = .{ .flow = undefined, .next_counter = 1, .current_token = null, .stale_rejections = 0 };
        self.flow = .{
            .ptr = self,
            .integration_id = integration_id,
            .candidate = candidate,
            .token_fn = nextToken,
        };
    }

    fn nextToken(ptr: *anyopaque) h.StepToken {
        const self: *FakeFlow = @ptrCast(@alignCast(ptr));
        self.next_counter += 1;
        var token: h.StepToken = std.mem.zeroes(h.StepToken);
        var counter = self.next_counter;
        var index: usize = 16;
        while (index > 0 and counter > 0) {
            index -= 1;
            token[index] = @truncate(counter);
            counter >>= 8;
        }
        self.current_token = token;
        return token;
    }

    fn checkToken(self: *FakeFlow, token: h.StepToken) h.DriverError!void {
        const current = self.current_token orelse {
            self.stale_rejections += 1;
            return error.InvalidConfig;
        };
        if (!std.mem.eql(u8, &token, &current)) {
            self.stale_rejections += 1;
            return error.InvalidConfig;
        }
    }

    pub fn validateInput(self: *FakeFlow, input: h.Input) h.DriverError!void {
        switch (input) {
            .start, .cancel => {},
            .confirmation => |confirmation| try self.checkToken(confirmation.token),
            .fields => |fields| try self.checkToken(fields.token),
            .retry => |retry| try self.checkToken(retry.token),
        }
    }

    pub fn dispatchSetup(self: *FakeFlow, comptime driver_module: type, input: h.Input) h.DriverError!h.Step {
        try self.validateInput(input);
        self.current_token = null;
        errdefer self.current_token = null;
        const step = try driver_module.Driver.setup(&self.flow, input);
        const step_token = stepTokenOf(step);
        const current = self.current_token orelse return error.InvalidConfig;
        if (!std.mem.eql(u8, &step_token, &current)) return error.InvalidConfig;
        return step;
    }
};

test "a setup step cannot reuse a token even when the input was current" {
    const ReusingDriver = struct {
        pub const Driver = struct {
            pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
                const token = switch (input) {
                    .start => flow.nextToken(),
                    .confirmation => |confirmation| confirmation.token,
                    else => return error.InvalidConfig,
                };
                return .{ .information = .{ .token = token, .title = "Confirm" } };
            }
        };
    };
    var flow = FakeFlow{};
    flow.init("sample", .{ .advertisement = .{} });
    const start = try flow.dispatchSetup(ReusingDriver, .start);
    const confirm = h.Input{ .confirmation = .{ .token = start.information.token } };
    try std.testing.expectError(error.InvalidConfig, flow.dispatchSetup(ReusingDriver, confirm));
    try std.testing.expectError(error.InvalidConfig, flow.validateInput(confirm));
}
