//! Expected protocol transitions, not a simulator. Each row is a point at
//! which the caller can cancel, including the gap between the two writes.
const p = @import("../../plan.zig");

pub const Action = enum { validate, dispatch, write_k, write_v, receive, prepare, commit };
pub const path = [_]struct { phase: p.Phase, writes: u32, next: ?Action }{
    .{ .phase = .queued, .writes = 0, .next = .validate },
    .{ .phase = .validated, .writes = 0, .next = .dispatch },
    .{ .phase = .in_flight, .writes = 0, .next = .write_k },
    .{ .phase = .writing, .writes = 1, .next = .write_v },
    .{ .phase = .writing, .writes = 2, .next = .receive },
    .{ .phase = .completion_received, .writes = 2, .next = .prepare },
    .{ .phase = .committing, .writes = 2, .next = .commit },
    .{ .phase = .done, .writes = 2, .next = null },
};

// Independently pin the actual lfm3_text 512-token capacity and redistribution
// at min N=128. A 513-token turn is not a 512-token call plus one padded row.
pub const panels = [_]struct { tokens: u32, lengths: []const u32 }{
    .{ .tokens = 128, .lengths = &.{128} },
    .{ .tokens = 129, .lengths = &.{129} },
    .{ .tokens = 256, .lengths = &.{256} },
    .{ .tokens = 512, .lengths = &.{512} },
    .{ .tokens = 513, .lengths = &.{ 384, 129 } },
    .{ .tokens = 639, .lengths = &.{ 384, 255 } },
    .{ .tokens = 640, .lengths = &.{ 512, 128 } },
    .{ .tokens = 1025, .lengths = &.{ 512, 384, 129 } },
};
