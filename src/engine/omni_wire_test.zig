const std = @import("std");
const testing = std.testing;
const model = @import("hexagon/model.zig");
const wire = @import("hexagon/wire.zig");
const Backend = @import("hexagon/backend.zig").Backend;
const workers = @import("threadpool.zig");

const epoch = 41;
const ticket = 7;
const max_word = std.math.maxInt(u32);

fn expectRejected(result: anytype) !void {
    _ = result catch return;
    return error.TestUnexpectedResult;
}

fn expectWords(comptime T: type, comptime fields: anytype) !void {
    try testing.expectEqual(32, @sizeOf(T));
    inline for (fields, 0..) |name, i| try testing.expectEqual(4 * i, @offsetOf(T, name));
}

test "Hexagon control and mailbox words use the DSP byte offsets" {
    try expectWords(wire.Control, .{ "version", "op", "epoch", "slot", "fd", "bytes", "status", "reserved" });
    try expectWords(wire.Request, .{ "sequence", "epoch", "op", "id", "n", "past", "slot", "offset" });
    try expectWords(wire.Reply, .{ "sequence", "epoch", "status", "op", "id", "n", "produced", "elapsed_us" });
    try testing.expectEqual(4096, wire.input_offset);
    try testing.expectEqual(80 * 1024 * 1024, wire.output_offset);
    try testing.expectEqual(96 * 1024 * 1024, wire.io_bytes);
}

fn gemm(m: usize, k: usize, n: u32) wire.Request {
    return .{
        .sequence = ticket,
        .epoch = epoch,
        .op = 1,
        .id = model.find(m, k).?.id,
        .n = n,
        .past = 0,
        .slot = 1,
        .offset = 0,
    };
}

fn flash(kind: model.Attention, n: u32, past: u32) wire.Request {
    return .{
        .sequence = ticket,
        .epoch = epoch,
        .op = 2,
        .id = @backingInt(kind),
        .n = n,
        .past = past,
        .slot = 0,
        .offset = 0,
    };
}

fn expectSizes(q: wire.Request, maps: []const usize, input: usize, output: usize) !void {
    const sizes = try wire.validate(q, epoch, ticket, maps);
    try testing.expectEqual(input, sizes.input);
    try testing.expectEqual(output, sizes.output);
    const alt = q.op & wire.bank_flag != 0;
    const input_offset = if (alt) wire.alt_input_offset else wire.input_offset;
    const output_offset = if (alt) wire.alt_output_offset else wire.output_offset;
    try testing.expect(input_offset + sizes.input * @sizeOf(f16) <= wire.output_offset);
    try testing.expect(output_offset + sizes.output * @sizeOf(f16) <= wire.io_bytes);
}

fn rejectField(q: wire.Request, maps: []const usize, comptime field: []const u8, value: u32) !void {
    var bad = q;
    @field(bad, field) = value;
    try expectRejected(wire.validate(bad, epoch, ticket, maps));
}

test "Hexagon requests require the current epoch and exactly the next nonzero ticket" {
    var q = flash(.text, 1, 0);
    try expectSizes(q, &.{}, 2048 + 2 * 512, 2048);
    try rejectField(q, &.{}, "epoch", epoch - 1);
    try rejectField(q, &.{}, "sequence", ticket - 1);
    try rejectField(q, &.{}, "sequence", ticket + 1);
    try rejectField(q, &.{}, "op", 0);
    try rejectField(q, &.{}, "op", 3);
    q.sequence = 1;
    _ = try wire.validate(q, epoch, 1, &.{});
    q.sequence = 0;
    try expectRejected(wire.validate(q, epoch, 0, &.{}));
}

test "Hexagon GEMM bounds the padded weight slab against the selected mapping, not its capacity" {
    // The 16-row gate still occupies a full M32 slab. The second map ends exactly at its last tile.
    const slab = 64 * 576;
    const maps = [_]usize{ slab, 4096 + slab };
    var q = gemm(16, 2048, 32);
    q.slot = 2;
    q.offset = 4096;
    try expectSizes(q, &maps, 32 * 2048, 32 * 16);
    try expectRejected(wire.validate(q, epoch, ticket, &.{ slab, maps[1] - 1 }));
    try rejectField(q, &maps, "slot", 0);
    try rejectField(q, &maps, "slot", 1);
    try rejectField(q, &maps, "slot", 3);
    try rejectField(q, &maps, "offset", 4096 + 128);
    try rejectField(q, &maps, "offset", max_word - 127);
    try rejectField(q, &maps, "offset", 64);
    try rejectField(q, &maps, "past", 1);
    try rejectField(q, &maps, "id", 0);
    try rejectField(q, &maps, "id", max_word);
    q.offset = 128;
    q.slot = 8;
    const slots: [9]usize = @splat(maps[1]);
    try expectSizes(q, slots[0..8], 32 * 2048, 32 * 16);
    try rejectField(q, &slots, "slot", 9);
}

test "Hexagon GEMM counts logical half elements and enforces each projection's panel limit" {
    const maps = [_]usize{240 * 64 * 576};
    for ([_]u32{ 1, 32, 512 }) |n| {
        try expectSizes(gemm(7680, 2048, n), &maps, 2048 * n, 7680 * n);
    }
    for ([_]u32{ 0, 513, max_word }) |n| {
        try expectRejected(wire.validate(gemm(7680, 2048, n), epoch, ticket, &maps));
    }
    const single = [_]struct { m: usize, k: usize, bytes: usize }{
        .{ .m = 128000, .k = 2048, .bytes = 4000 * 64 * 576 },
        .{ .m = 12288, .k = 2048, .bytes = 384 * 64 * 576 },
        .{ .m = 2017, .k = 1024, .bytes = 64 * 32 * 576 },
    };
    for (single) |head| {
        const q = gemm(head.m, head.k, 1);
        try expectSizes(q, &.{head.bytes}, head.k, head.m);
        try expectRejected(wire.validate(q, epoch, ticket, &.{head.bytes - 1}));
        try rejectField(q, &.{head.bytes}, "n", 2);
    }
}

test "Hexagon FFN consumes and produces n rows of model width for each supported up projection" {
    const shapes = [_]struct { m: usize, k: usize }{
        .{ .m = 7680, .k = 2048 },
        .{ .m = 1792, .k = 768 },
        .{ .m = 2816, .k = 1024 },
        .{ .m = 2304, .k = 512 },
    };
    for (shapes) |s| {
        const slab: u32 = @intCast((s.m / 32) * (s.k / 32) * 576);
        const maps = [_]usize{3 * slab};
        var q = gemm(s.m, s.k, 1);
        q.op = 3;
        q.past = 1;
        q.slot = slab | 1;
        q.offset = (2 * slab) | 1;
        try expectSizes(q, &maps, s.k, s.k);
        try rejectField(q, &maps, "id", model.find(s.k, s.m).?.id);
        q.n = 512;
        try expectSizes(q, &maps, 512 * s.k, 512 * s.k);
        for ([_]u32{ 0, 513, max_word }) |n| try rejectField(q, &maps, "n", n);
    }
}

test "Hexagon FFN checks each packed reference against its own weight segment" {
    const slab = 240 * 64 * 576;
    const maps = [_]usize{ slab + 128, slab + 4096, slab + 256 };
    var q = gemm(7680, 2048, 33);
    q.op = 3;
    q.past = 256 | 3;
    q.slot = 128 | 1;
    q.offset = 4096 | 2;
    try expectSizes(q, &maps, 33 * 2048, 33 * 2048);
    try rejectField(q, &maps, "id", model.find(16, 2048).?.id);
    try rejectField(q, &maps, "id", max_word);
    try rejectField(q, &maps, "offset", 4096 | 3);
    inline for (.{ "past", "slot", "offset" }, .{ 2, 0, 1 }) |field, index| {
        var short = maps;
        short[index] -= 1;
        try expectRejected(wire.validate(q, epoch, ticket, &short));
        short[index] = 256 * 1024 * 1024 + 1;
        try expectRejected(wire.validate(q, epoch, ticket, &short));
        try rejectField(q, &maps, field, @field(q, field) + 128);
        for ([_]u32{ 0, 128, 4, 64 | 1, (max_word - 127) | 1 }) |ref| {
            try rejectField(q, &maps, field, ref);
        }
    }
    const slots: [9]usize = @splat(slab + 4096);
    q.slot = 128 | 8;
    try expectSizes(q, slots[0..8], 33 * 2048, 33 * 2048);
    try rejectField(q, slots[0..8], "slot", 128 | 9);
    try expectRejected(wire.validate(q, epoch, ticket, &slots));
}

test "Hexagon QKVG reads one input and returns four unpadded matrices from a shared segment" {
    const q_bytes = 64 * 64 * 576;
    const kv_bytes = 16 * 64 * 576;
    const gate_bytes = 64 * 576;
    const maps = [_]usize{q_bytes + 2 * kv_bytes + gate_bytes};
    var q: wire.Request = .{
        .sequence = ticket,
        .epoch = epoch,
        .op = 4,
        .id = wire.ref(1, 0),
        .n = 1,
        .past = wire.ref(1, q_bytes),
        .slot = wire.ref(1, q_bytes + kv_bytes),
        .offset = wire.ref(1, q_bytes + 2 * kv_bytes),
    };
    for ([_]u32{ 1, 32, 33, 512 }) |n| {
        q.n = n;
        try expectSizes(q, &maps, n * 2048, n * (2048 + 512 + 512 + 16));
    }
    for ([_]u32{ 0, 513, max_word }) |n| try rejectField(q, &maps, "n", n);
    try expectRejected(wire.validate(q, epoch, ticket, &.{maps[0] - 1}));
}

test "Hexagon QKVG checks all four packed refs including id and the padded gate" {
    const maps = [_]usize{ 256 + 16 * 64 * 576, 128 + 64 * 576, 512 + 64 * 64 * 576, 4096 + 16 * 64 * 576 };
    const q: wire.Request = .{
        .sequence = ticket,
        .epoch = epoch,
        .op = 4,
        .id = wire.ref(3, 512),
        .n = 31,
        .past = wire.ref(4, 4096),
        .slot = wire.ref(1, 256),
        .offset = wire.ref(2, 128),
    };
    try expectSizes(q, &maps, 31 * 2048, 31 * 3088);
    inline for (.{ "id", "past", "slot", "offset" }, .{ 2, 3, 0, 1 }) |field, index| {
        var short = maps;
        short[index] -= 1;
        try expectRejected(wire.validate(q, epoch, ticket, &short));
        short[index] = 256 * 1024 * 1024 + 1;
        try expectRejected(wire.validate(q, epoch, ticket, &short));
        try rejectField(q, &maps, field, @field(q, field) + 128);
        for ([_]u32{ 0, 128, 5, 64 | 3, (max_word - 127) | 3 }) |bad| {
            try rejectField(q, &maps, field, bad);
        }
    }
    var reply: wire.Reply = .{
        .sequence = ticket,
        .epoch = epoch,
        .status = 0,
        .op = 4,
        .id = q.id,
        .n = q.n,
        .produced = q.n * 3088,
        .elapsed_us = 73,
    };
    try wire.check(q, reply, q.n * 3088);
    reply.id = model.find(2048, 2048).?.id;
    try testing.expectError(error.InvalidReply, wire.check(q, reply, q.n * 3088));
}

fn expectIntegerPrefill(request: wire.Request, maps: []const usize, legacy_op: u32, width: u32) !void {
    var q = request;
    for (33..513) |n| {
        q.n = @intCast(n);
        try expectSizes(q, maps, n * 2048, n * width);
    }
    for (0..33) |n| try rejectField(q, maps, "n", @intCast(n));
    for ([_]u32{ 513, 576, max_word }) |n| try rejectField(q, maps, "n", n);

    // A padded DSP tile must never enlarge the logical reply.
    q.n = 511;
    var reply: wire.Reply = .{
        .sequence = q.sequence,
        .epoch = q.epoch,
        .status = 0,
        .op = q.op,
        .id = q.id,
        .n = q.n,
        .produced = q.n * width,
        .elapsed_us = 73,
    };
    const expected = q.n * width;
    try wire.check(q, reply, expected);
    reply.produced = 512 * width;
    try testing.expectError(error.InvalidReply, wire.check(q, reply, expected));
    reply.produced = expected;
    reply.op = legacy_op;
    try testing.expectError(error.InvalidReply, wire.check(q, reply, expected));
}

test "Hexagon integer GEMM accepts only the two text projections with aligned V2 weights" {
    for ([_]u32{ 2048, 6144 }) |m| {
        const bytes = (m / 32) * 64 * 576;
        const maps = [_]usize{ bytes, 128 + bytes };
        var q = gemm(m, 2048, 64);
        q.op = 9;
        q.slot = 2;
        q.offset = 128;
        try expectIntegerPrefill(q, &maps, 1, m);
        try expectRejected(wire.validate(q, epoch, ticket, &.{ bytes, maps[1] - 1 }));
        try rejectField(q, &maps, "slot", 0);
        try rejectField(q, &maps, "slot", 1);
        try rejectField(q, &maps, "offset", 64);
        try rejectField(q, &maps, "past", 1);
    }
    for (model.projections) |p| {
        if (p.max_n < 64 or (p.k == 2048 and (p.m == 2048 or p.m == 6144))) continue;
        const q = gemm(p.m, p.k, 64);
        try expectSizes(q, &.{p.bytes}, 64 * p.k, 64 * p.m);
        try rejectField(q, &.{p.bytes}, "op", 9);
    }
}

fn rejectIntegerRef(q: wire.Request, maps: anytype, comptime field: []const u8) !void {
    const ref = @field(q, field);
    var short = maps;
    short[(ref & 127) - 1] -= 1;
    try expectRejected(wire.validate(q, epoch, ticket, &short));
    try rejectField(q, &maps, field, ref & ~@as(u32, 127));
    try rejectField(q, &maps, field, ref | 64);
    try rejectField(q, &maps, field, ref + 128);
}

test "Hexagon integer FFN requires the text up ID and three complete packed refs" {
    const slab = 240 * 64 * 576;
    const maps = [_]usize{ 128 + slab, 256 + slab, 512 + slab };
    var q = gemm(7680, 2048, 64);
    q.op = 11;
    q.past = wire.ref(2, 256);
    q.slot = wire.ref(3, 512);
    q.offset = wire.ref(1, 128);
    try expectIntegerPrefill(q, &maps, 3, 2048);
    inline for (.{ "past", "slot", "offset" }) |field| try rejectIntegerRef(q, maps, field);
    for (model.ffns) |f| {
        if (f.up.id != q.id) try rejectField(q, &maps, "id", f.up.id);
        try rejectField(q, &maps, "id", f.down.id);
    }
}

test "Hexagon integer QKVG checks all four packed refs and returns an unpadded gate" {
    const maps = [_]usize{ 256 + 16 * 64 * 576, 128 + 64 * 576, 512 + 64 * 64 * 576, 4096 + 16 * 64 * 576 };
    const q: wire.Request = .{
        .sequence = ticket,
        .epoch = epoch,
        .op = 12,
        .id = wire.ref(3, 512),
        .n = 64,
        .past = wire.ref(4, 4096),
        .slot = wire.ref(1, 256),
        .offset = wire.ref(2, 128),
    };
    try expectIntegerPrefill(q, &maps, 4, 2048 + 512 + 512 + 16);
    inline for (.{ "id", "past", "slot", "offset" }) |field| try rejectIntegerRef(q, maps, field);
}

test "Hexagon integer prefill opcodes do not enable attention or reserved commands" {
    const q = flash(.text, 64, 0);
    try expectSizes(q, &.{}, 64 * (2048 + 2 * 512), 64 * 2048);
    for ([_]u32{ 8, 10, 13 }) |op| try rejectField(q, &.{}, "op", op);
}

test "Hexagon full attention includes current K and V exactly once up to 32768 positions" {
    for ([_]u32{ 1, 32, 256, 512 }) |n| {
        const q = flash(.text, n, 32768 - n);
        try expectSizes(q, &.{}, n * 2048 + 2 * 32768 * 512, n * 2048);
        try rejectField(q, &.{}, "past", q.past + 1);
        try rejectField(q, &.{}, "past", max_word);
    }
    const q = flash(.text, 32, 0);
    try expectSizes(q, &.{}, 32 * (2048 + 2 * 512), 32 * 2048);
    for ([_]u32{ 0, 513, max_word }) |n| try rejectField(q, &.{}, "n", n);
    try rejectField(q, &.{}, "id", 0);
    try rejectField(q, &.{}, "id", max_word);
    try rejectField(q, &.{4096}, "slot", 1);
    try rejectField(q, &.{}, "offset", 128);
}

test "Hexagon sliding windows limit the visible prefix, not the current panel" {
    const windows = [_]struct { kind: model.Attention, past: u32, width: usize, kv: usize }{
        .{ .kind = .sliding, .past = 255, .width = 2048, .kv = 512 },
        .{ .kind = .audio, .past = 31, .width = 768, .kv = 384 },
        .{ .kind = .codec, .past = 29, .width = 512, .kv = 128 },
    };
    for (windows) |w| {
        for ([_]u32{ 1, 32, 256, 512 }) |n| {
            const q = flash(w.kind, n, w.past);
            const queries = n * w.width;
            try expectSizes(q, &.{}, queries + 2 * (w.past + n) * w.kv, queries);
            try rejectField(q, &.{}, "past", w.past + 1);
        }
        try expectRejected(wire.validate(flash(w.kind, 513, 0), epoch, ticket, &.{}));
    }
}

test "Hexagon bidirectional depth takes exactly twelve current positions and no prefix" {
    const q = flash(.depth, 12, 0);
    try expectSizes(q, &.{}, 12 * (1024 + 2 * 256), 12 * 1024);
    try rejectField(q, &.{}, "past", 1);
    for ([_]u32{ 0, 1, 11, 13, 32, 513 }) |n| try rejectField(q, &.{}, "n", n);
}

test "Hexagon completion must echo the command and report success with an exact element count" {
    const q = gemm(16, 2048, 32);
    const elements = 32 * 16;
    const reply: wire.Reply = .{
        .sequence = q.sequence,
        .epoch = q.epoch,
        .status = 0,
        .op = q.op,
        .id = q.id,
        .n = q.n,
        .produced = elements,
        .elapsed_us = 73,
    };
    try wire.check(q, reply, elements);
    inline for (.{ "sequence", "epoch", "op", "id", "n" }) |field| {
        var bad = reply;
        @field(bad, field) += 1;
        try expectRejected(wire.check(q, bad, elements));
    }
    for ([_]u32{ 0, elements - 1, elements + 1, elements * @sizeOf(f16) }) |produced| {
        var bad = reply;
        bad.produced = produced;
        try expectRejected(wire.check(q, bad, elements));
    }
    try expectRejected(wire.check(q, reply, elements - 1));
    for ([_]u32{ 1, 2, 3, 4, max_word }) |status| {
        var bad = reply;
        bad.status = status;
        try expectRejected(wire.check(q, bad, elements));
    }
}

test "Hexagon closed backend honors projection cancellation and never publishes failed products" {
    var backend: Backend = .{};
    const shape: model.Shape = .{ .m = 16, .k = 2048, .n = 1 };
    const weights: [16 * 2048 * @sizeOf(f32)]u8 align(4) = @splat(0);
    var x: [2048]f32 = @splat(1);
    const sentinel: [16]f32 = @splat(-23);
    var y = sentinel;
    var token: workers.CancelToken = .{};
    token.cancel();
    try testing.expectError(error.Cancelled, backend.project(.F32, &weights, &x, &y, shape, &token));
    try testing.expectEqualSlices(f32, &sentinel, &y);
    try expectRejected(backend.project(.F32, &weights, &x, &y, shape, null));
    try expectRejected(backend.project(.F32, weights[1..], &x, &y, shape, null));
    try expectRejected(backend.project(.F32, &weights, x[0..2047], &y, shape, null));
    try expectRejected(backend.project(.F32, &weights, &x, y[0..15], shape, null));
    try expectRejected(backend.project(.F32, &weights, &x, x[0..16], shape, null));
    try testing.expectEqualSlices(f32, &@as([16]f32, @splat(1)), x[0..16]);
    const unknown: model.Shape = .{ .m = 15, .k = 2048, .n = 1 };
    try expectRejected(backend.project(.F32, weights[0 .. 15 * 2048 * @sizeOf(f32)], &x, y[0..15], unknown, null));
    x[2047] = 70000;
    try expectRejected(backend.project(.F32, &weights, &x, &y, shape, null));
    x[2047] = std.math.nan(f32);
    try expectRejected(backend.project(.F32, &weights, &x, &y, shape, null));
    try testing.expectEqualSlices(f32, &sentinel, &y);
    try testing.expectEqual(0, backend.projections);
}

test "Hexagon cancelled or unavailable depth attention leaves caller output untouched" {
    var backend: Backend = .{};
    const q: [12 * 1024]f32 = @splat(1);
    const k: [12 * 256]f32 = @splat(2);
    const v: [12 * 256]f32 = @splat(3);
    const sentinel: [q.len]f32 = @splat(-7);
    var output = sentinel;
    var token: workers.CancelToken = .{};
    token.cancel();
    try testing.expectError(error.Cancelled, backend.flash(.depth, null, &q, &k, &v, &output, null, &token));
    try testing.expectEqualSlices(f32, &sentinel, &output);
    try expectRejected(backend.flash(.depth, null, &q, &k, &v, &output, null, null));
    try testing.expectEqualSlices(f32, &sentinel, &output);
    try testing.expectEqual(0, backend.attentions);
}

fn expectPaired(q: wire.Request, maps: []const usize, base_op: u32, input: usize, output: u32) !void {
    try expectSizes(q, maps, input, output);
    for (0..514) |n| {
        if (n != 256 and n != 512) try rejectField(q, maps, "n", @intCast(n));
    }
    try rejectField(q, maps, "op", q.op | 32);
    try rejectField(q, maps, "op", q.op | 0x80000000);

    var reply: wire.Reply = .{
        .sequence = ticket,
        .epoch = epoch,
        .status = 0,
        .op = q.op,
        .id = q.id,
        .n = q.n,
        .produced = output,
        .elapsed_us = 73,
    };
    try wire.check(q, reply, output);
    var first = q;
    first.op = base_op;
    try expectSizes(first, maps, input, output);
    try testing.expectError(error.InvalidReply, wire.check(first, reply, output));
    reply.op = base_op;
    try testing.expectError(error.InvalidReply, wire.check(q, reply, output));
}

test "Hexagon alternate bank admits 256 and 512 row integer text projections, FFN and QKVG with complete weights" {
    try testing.expectEqual(16, wire.bank_flag);
    try testing.expectEqual(40 * 1024 * 1024, wire.alt_input_offset);
    try testing.expectEqual(88 * 1024 * 1024, wire.alt_output_offset);
    for ([_]u32{ 256, 512 }) |n| try expectAlternatePrefill(n);
}

fn expectAlternatePrefill(n: u32) !void {
    for ([_]u32{ 2048, 6144 }) |m| {
        const bytes = 128 + (m / 32) * 64 * 576;
        var q = gemm(m, 2048, n);
        q.op = 25;
        q.offset = 128;
        try expectPaired(q, &.{bytes}, 9, n * 2048, n * m);
        try expectRejected(wire.validate(q, epoch, ticket, &.{bytes - 1}));
        try rejectField(q, &.{bytes}, "op", 17);
        try rejectField(q, &.{bytes}, "id", model.find(512, 2048).?.id);
        try rejectField(q, &.{bytes}, "offset", 64);
        try rejectField(q, &.{bytes}, "past", 1);
    }

    const slab = 240 * 64 * 576;
    const ffn_maps = [_]usize{ 128 + slab, 256 + slab, 512 + slab };
    var ffn = gemm(7680, 2048, n);
    ffn.op = 27;
    ffn.past = wire.ref(2, 256);
    ffn.slot = wire.ref(3, 512);
    ffn.offset = wire.ref(1, 128);
    try expectPaired(ffn, &ffn_maps, 11, n * 2048, n * 2048);
    try rejectField(ffn, &ffn_maps, "op", 19);
    try rejectField(ffn, &ffn_maps, "id", model.find(1792, 768).?.id);
    inline for (.{ "past", "slot", "offset" }) |field| try rejectIntegerRef(ffn, ffn_maps, field);

    const maps = [_]usize{ 256 + 16 * 64 * 576, 128 + 64 * 576, 512 + 64 * 64 * 576, 4096 + 16 * 64 * 576 };
    const qkvg: wire.Request = .{
        .sequence = ticket,
        .epoch = epoch,
        .op = 28,
        .id = wire.ref(3, 512),
        .n = n,
        .past = wire.ref(4, 4096),
        .slot = wire.ref(1, 256),
        .offset = wire.ref(2, 128),
    };
    try expectPaired(qkvg, &maps, 12, n * 2048, n * 3088);
    try rejectField(qkvg, &maps, "op", 20);
    inline for (.{ "id", "past", "slot", "offset" }) |field| try rejectIntegerRef(qkvg, maps, field);
}

test "Hexagon alternate Flash bounds full text by packed bank size and sliding text by window" {
    try expectAlternateFlash(256, 19712);
    try expectAlternateFlash(512, 18944);
    try rejectField(flash(.depth, 12, 0), &.{}, "op", 18);
}

fn expectAlternateFlash(n: u32, last_past: u32) !void {
    var q = flash(.text, n, last_past);
    q.op = 18;
    try expectPaired(q, &.{}, 2, 40 * 1024 * 1024 / @sizeOf(f16), n * 2048);
    try rejectField(q, &.{}, "past", last_past + 1);
    try rejectField(q, &.{}, "past", max_word);
    try rejectField(q, &.{4096}, "slot", 1);
    try rejectField(q, &.{}, "offset", 128);
    try expectSizes(flash(.text, n, last_past + 1), &.{}, n * 2048 + 2 * (last_past + 1 + n) * 512, n * 2048);
    q.past = 0;
    try expectPaired(q, &.{}, 2, n * (2048 + 2 * 512), n * 2048);

    q = flash(.sliding, n, 255);
    q.op = 18;
    try expectPaired(q, &.{}, 2, n * 2048 + 2 * (255 + n) * 512, n * 2048);
    try rejectField(q, &.{}, "past", 256);
    for ([_]model.Attention{ .audio, .codec, .depth }) |kind| {
        try rejectField(flash(kind, n, 0), &.{}, "op", 18);
    }
    for ([_]u32{ 16, 21, 24, 26, 29, 34, max_word }) |op| try rejectField(q, &.{}, "op", op);
}
