//! Portable, single-owner session contract. The fake device inverts a byte
//! range; only registration sees host addresses. Time advances only on advance.
const std = @import("std");
const testing = std.testing;

pub const Error = error{
    Unsupported,
    Full,
    Empty,
    InvalidLength,
    Misaligned,
    Overflow,
    OutOfBounds,
    Overlap,
    InvalidBuffer,
    Busy,
    Quarantined,
    InvalidDescriptor,
    InvalidTicket,
    InvalidTimeout,
    InvalidState,
    InvalidEpoch,
    Closed,
};

pub const Capabilities = struct {
    queue_depth: usize,
    buffer_count: usize,
    alignment: usize,
    max_transfer: usize,
};

pub const BufferId = struct { epoch: u64, serial: u64 };
pub const Region = struct { buffer: BufferId, offset: usize };
pub const Request = struct { src: Region, dst: Region, len: usize };
pub const Ticket = struct { epoch: u64, slot: usize, generation: u64 };
pub const Command = struct { ticket: Ticket, request: Request };
pub const Reply = struct { ticket: Ticket, len: usize };
pub const Outcome = enum { completed, cancelled, timed_out, lost, shutdown };
pub const Completion = struct { ticket: Ticket, outcome: Outcome };

const Span = struct {
    begin: usize,
    end: usize,

    fn of(bytes: []const u8) Error!Span {
        const begin = @intFromPtr(bytes.ptr);
        return .{ .begin = begin, .end = try std.math.add(usize, begin, bytes.len) };
    }

    fn overlaps(a: Span, b: Span) bool {
        return a.begin < b.end and b.begin < a.end;
    }
};

fn invert(src: []const u8, dst: []u8) void {
    for (src, dst) |byte, *out| out.* = ~byte;
}

/// Synchronous oracle: dst[i] = ~src[i] for equal-length, disjoint slices.
pub fn reference(src: []const u8, dst: []u8) Error!void {
    if (src.len != dst.len) return error.InvalidLength;
    if ((try Span.of(src)).overlaps(try Span.of(dst))) return error.Overlap;
    invert(src, dst);
}

pub const Session = struct {
    pub const capabilities: Capabilities = .{
        .queue_depth = 3,
        .buffer_count = 8,
        .alignment = 128,
        .max_transfer = 512,
    };

    epoch: u64,
    state: enum { open, closed, torn_down } = .open,
    clock: u64 = 0,
    last_serial: u64 = 0,
    buffers: [capabilities.buffer_count]?Registration = @splat(null),
    slots: [capabilities.queue_depth]Slot = @splat(.{}),
    free: Queue = .{},
    pending: Queue = .{},
    completed: Queue = .{},

    const Registration = struct {
        serial: u64,
        bytes: []u8,
        // Poll releases the host reservation; only teardown releases the device.
        busy: bool = false,
        quarantined: bool = false,

        fn checkAvailable(self: *const Registration) Error!void {
            if (self.quarantined) return error.Quarantined;
            if (self.busy) return error.Busy;
        }
    };

    const Slot = struct {
        generation: u64 = 0,
        phase: union(enum) { free, queued, dispatched, awaiting_reply, terminal: Outcome } = .free,
        request: Request = undefined,
        registrations: [2]usize = undefined,
        deadline: u64 = undefined,
        prev: ?usize = null,
        next: ?usize = null,

        fn active(self: *const Slot) bool {
            return switch (self.phase) {
                .queued, .dispatched, .awaiting_reply => true,
                .free, .terminal => false,
            };
        }
    };

    // A slot belongs to at most one FIFO. Index links let cancellation unlink
    // any queued request without moving slots or invalidating other tickets.
    const Queue = struct {
        head: ?usize = null,
        tail: ?usize = null,

        fn push(self: *Queue, slots: []Slot, index: usize) void {
            slots[index].prev = self.tail;
            slots[index].next = null;
            if (self.tail) |tail| slots[tail].next = index else self.head = index;
            self.tail = index;
        }

        fn remove(self: *Queue, slots: []Slot, index: usize) void {
            const slot = &slots[index];
            if (slot.prev) |prev| slots[prev].next = slot.next else self.head = slot.next;
            if (slot.next) |next| slots[next].prev = slot.prev else self.tail = slot.prev;
        }

        fn pop(self: *Queue, slots: []Slot) Error!usize {
            const index = self.head orelse return error.Empty;
            self.remove(slots, index);
            return index;
        }
    };

    /// The transport supplies the initial epoch. Reopen advances it.
    pub fn init(epoch: u64) Error!Session {
        var session = Session{ .epoch = epoch };
        for (0..session.slots.len) |i| session.free.push(&session.slots, i);
        return session;
    }

    /// The caller keeps backing memory alive until unregister succeeds.
    pub fn register(self: *Session, bytes: []u8) Error!BufferId {
        if (self.state != .open) return error.Closed;
        if (bytes.len == 0 or bytes.len % capabilities.alignment != 0) return error.InvalidLength;
        const span = try Span.of(bytes);
        if (span.begin % capabilities.alignment != 0) return error.Misaligned;

        var empty: ?usize = null;
        for (&self.buffers, 0..) |*entry, i| {
            if (entry.*) |*reg| {
                if (span.overlaps(try Span.of(reg.bytes))) return error.Overlap;
            } else if (empty == null) {
                empty = i;
            }
        }
        const index = empty orelse return error.Full;
        self.last_serial = try std.math.add(u64, self.last_serial, 1);
        self.buffers[index] = .{ .serial = self.last_serial, .bytes = bytes };
        return .{ .epoch = self.epoch, .serial = self.last_serial };
    }

    fn bufferIndex(self: *const Session, id: BufferId) Error!usize {
        if (id.epoch != self.epoch) return error.InvalidBuffer;
        for (&self.buffers, 0..) |*entry, i| {
            if (entry.*) |*reg| {
                if (reg.serial == id.serial) return i;
            }
        }
        return error.InvalidBuffer;
    }

    pub fn unregister(self: *Session, id: BufferId) Error!void {
        const index = try self.bufferIndex(id);
        try self.buffers[index].?.checkAvailable();
        self.buffers[index] = null;
    }

    const Transfer = struct {
        registrations: [2]usize,
        src: []const u8,
        dst: []u8,
    };

    fn regionBytes(bytes: []u8, offset: usize, len: usize) Error![]u8 {
        if (offset % capabilities.alignment != 0) return error.Misaligned;
        const end = try std.math.add(usize, offset, len);
        if (end > bytes.len) return error.OutOfBounds;
        return bytes[offset..end];
    }

    fn validate(self: *const Session, req: *const Request) Error!Transfer {
        if (req.len == 0 or req.len > capabilities.max_transfer or req.len % capabilities.alignment != 0)
            return error.InvalidLength;
        const src_index = try self.bufferIndex(req.src.buffer);
        const dst_index = try self.bufferIndex(req.dst.buffer);
        const src = try regionBytes(self.buffers[src_index].?.bytes, req.src.offset, req.len);
        const dst = try regionBytes(self.buffers[dst_index].?.bytes, req.dst.offset, req.len);
        // Distinct registrations are already disjoint, including quarantined ones.
        if (src_index == dst_index and (try Span.of(src)).overlaps(try Span.of(dst))) return error.Overlap;
        return .{ .registrations = .{ src_index, dst_index }, .src = src, .dst = dst };
    }

    fn ticketFor(self: *const Session, index: usize) Ticket {
        return .{ .epoch = self.epoch, .slot = index, .generation = self.slots[index].generation };
    }

    fn activeSlot(self: *Session, ticket: Ticket) Error!*Slot {
        if (ticket.epoch != self.epoch or ticket.slot >= self.slots.len) return error.InvalidTicket;
        const slot = &self.slots[ticket.slot];
        if (ticket.generation != slot.generation or !slot.active()) return error.InvalidTicket;
        return slot;
    }

    /// Reserve one slot and both registrations for a relative timeout in ticks.
    pub fn submit(self: *Session, req: Request, timeout: u64) Error!Ticket {
        if (self.state != .open) return error.Closed;
        if (timeout == 0) return error.InvalidTimeout;
        const deadline = try std.math.add(u64, self.clock, timeout);
        const transfer = try self.validate(&req);
        for (transfer.registrations) |i| try self.buffers[i].?.checkAvailable();
        const index = self.free.head orelse return error.Full;
        const slot = &self.slots[index];
        const generation = try std.math.add(u64, slot.generation, 1);

        self.free.remove(&self.slots, index);
        slot.generation = generation;
        slot.phase = .queued;
        slot.request = req;
        slot.deadline = deadline;
        slot.registrations = transfer.registrations;
        for (slot.registrations) |i| self.buffers[i].?.busy = true;
        self.pending.push(&self.slots, index);
        return self.ticketFor(index);
    }

    /// FIFO handoff transfers ownership to the fake device, not to the caller.
    pub fn dispatch(self: *Session) Error!Command {
        const index = try self.pending.pop(&self.slots);
        const slot = &self.slots[index];
        slot.phase = .dispatched;
        return .{ .ticket = self.ticketFor(index), .request = slot.request };
    }

    /// Device boundary: revalidate even a command modified after dispatch.
    pub fn dma(self: *Session, cmd: Command) Error!Reply {
        const slot = try self.activeSlot(cmd.ticket);
        if (slot.phase != .dispatched) return error.InvalidTicket;
        const transfer = try self.validate(&cmd.request);
        if (!std.meta.eql(cmd.request, slot.request)) return error.InvalidDescriptor;
        invert(transfer.src, transfer.dst);
        slot.phase = .awaiting_reply;
        return .{ .ticket = cmd.ticket, .len = cmd.request.len };
    }

    /// Host boundary: a DMA write and delivery of its reply are separate events.
    pub fn complete(self: *Session, reply: Reply) Error!void {
        const slot = try self.activeSlot(reply.ticket);
        if (slot.phase != .awaiting_reply) return error.InvalidTicket;
        if (reply.len != slot.request.len) return error.InvalidLength;
        self.retire(reply.ticket.slot, .completed);
    }

    fn retire(self: *Session, index: usize, outcome: Outcome) void {
        const slot = &self.slots[index];
        if (slot.phase == .queued) {
            self.pending.remove(&self.slots, index);
        } else if (outcome != .completed) {
            for (slot.registrations) |i| self.buffers[i].?.quarantined = true;
        }
        slot.phase = .{ .terminal = outcome };
        self.completed.push(&self.slots, index);
    }

    /// Consume one terminal outcome and return its slot. Quarantine survives poll.
    pub fn poll(self: *Session) Error!Completion {
        const index = try self.completed.pop(&self.slots);
        const slot = &self.slots[index];
        const outcome = slot.phase.terminal;
        for (slot.registrations) |i| self.buffers[i].?.busy = false;
        slot.phase = .free;
        self.free.push(&self.slots, index);
        return .{ .ticket = self.ticketFor(index), .outcome = outcome };
    }

    pub fn cancel(self: *Session, ticket: Ticket) Error!void {
        _ = try self.activeSlot(ticket);
        self.retire(ticket.slot, .cancelled);
    }

    pub fn advance(self: *Session, ticks: u64) Error!void {
        self.clock = try std.math.add(u64, self.clock, ticks);
        for (&self.slots, 0..) |*slot, i| {
            if (slot.active() and slot.deadline <= self.clock) self.retire(i, .timed_out);
        }
    }

    fn close(self: *Session, outcome: Outcome) void {
        if (self.state != .open) return;
        self.state = .closed;
        for (&self.slots, 0..) |*slot, i| {
            if (slot.active()) self.retire(i, outcome);
        }
    }

    pub fn lose(self: *Session) Error!void {
        self.close(.lost);
    }

    pub fn shutdown(self: *Session) Error!void {
        self.close(.shutdown);
    }

    /// Only a transport acknowledgement for this closed epoch ends quarantine.
    pub fn confirmTeardown(self: *Session, epoch: u64) Error!void {
        if (epoch != self.epoch) return error.InvalidEpoch;
        if (self.state != .closed) return error.InvalidState;
        self.state = .torn_down;
        for (&self.buffers) |*entry| {
            if (entry.*) |*reg| reg.quarantined = false;
        }
    }

    pub fn reopen(self: *Session) Error!u64 {
        if (self.state != .torn_down or self.completed.head != null) return error.InvalidState;
        for (&self.buffers) |*entry| {
            if (entry.* != null) return error.InvalidState;
        }
        const epoch = try std.math.add(u64, self.epoch, 1);
        self.* = try init(epoch);
        return epoch;
    }
};

const caps = Session.capabilities;
const unit = caps.alignment;
const extent = caps.max_transfer + unit;
const first_epoch = 37;
const ttl = 10;
const untouched = 0x79;

const Pair = struct {
    input: [extent]u8 align(unit) = @splat(0x35),
    output: [extent]u8 align(unit) = @splat(untouched),

    fn attach(self: *Pair, s: *Session) !Request {
        return .{
            .src = .{ .buffer = try s.register(&self.input), .offset = unit },
            .dst = .{ .buffer = try s.register(&self.output), .offset = 2 * unit },
            .len = 2 * unit,
        };
    }

    fn expectUntouched(self: *const Pair) !void {
        try testing.expect(std.mem.allEqual(u8, &self.input, 0x35));
        try testing.expect(std.mem.allEqual(u8, &self.output, untouched));
    }
};

fn detach(s: *Session, req: Request) !void {
    try s.unregister(req.src.buffer);
    try s.unregister(req.dst.buffer);
}

fn expectHeld(s: *Session, req: Request, reason: Error) !void {
    try testing.expectError(reason, s.unregister(req.src.buffer));
    try testing.expectError(reason, s.unregister(req.dst.buffer));
}

fn start(s: *Session, req: Request) !Command {
    const ticket = try s.submit(req, ttl);
    const cmd = try s.dispatch();
    try testing.expectEqualDeep(Command{ .ticket = ticket, .request = req }, cmd);
    return cmd;
}

fn expectOnly(s: *Session, ticket: Ticket, outcome: Outcome) !void {
    try testing.expectEqualDeep(Completion{ .ticket = ticket, .outcome = outcome }, try s.poll());
    try testing.expectError(error.Empty, s.poll());
}

fn finish(s: *Session, cmd: Command) !void {
    const reply = try s.dma(cmd);
    try testing.expectEqualDeep(Reply{ .ticket = cmd.ticket, .len = cmd.request.len }, reply);
    try s.complete(reply);
    try expectOnly(s, cmd.ticket, .completed);
}

fn expectObsolete(s: *Session, cmd: Command) !void {
    try testing.expectError(error.InvalidTicket, s.dma(cmd));
    try testing.expectError(error.InvalidTicket, s.complete(.{ .ticket = cmd.ticket, .len = cmd.request.len }));
    try testing.expectError(error.InvalidTicket, s.cancel(cmd.ticket));
}

test "reference inverts bytes and rejects unequal or overlapping spans" {
    var src = [_]u8{ 0x00, 0x83, 0x7f, 0xff };
    var dst: [4]u8 = @splat(0);
    try reference(&src, &dst);
    try testing.expectEqualSlices(u8, &.{ 0xff, 0x7c, 0x80, 0x00 }, &dst);
    try testing.expectError(error.InvalidLength, reference(&src, dst[0..3]));
    try testing.expectError(error.Overlap, reference(src[0..3], src[1..4]));
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x83, 0x7f, 0xff }, &src);
}

test "sequential transfers match the reference at aligned offsets and exact ends" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    var req = try pair.attach(&s);
    for (1..caps.max_transfer / unit + 1) |n| {
        for (&pair.input, 0..) |*byte, i| byte.* = @truncate(i * 13 + n);
        req.len = n * unit;
        req.src.offset = extent - req.len;
        req.dst.offset = if (n % 2 == 0) 0 else extent - req.len;
        @memset(&pair.output, untouched);
        var expected: [extent]u8 = @splat(untouched);
        try reference(pair.input[req.src.offset..], expected[req.dst.offset..][0..req.len]);
        try finish(&s, try start(&s, req));
        try testing.expectEqualSlices(u8, &expected, &pair.output);
        for (pair.input, 0..) |byte, i| try testing.expectEqual(@as(u8, @truncate(i * 13 + n)), byte);
    }
    try detach(&s, req);
}

test "full queue wraps in FIFO order without overwriting unread completions" {
    var s = try Session.init(first_epoch);
    try testing.expectError(error.Empty, s.dispatch());
    try testing.expectError(error.Empty, s.poll());
    var pairs: [caps.queue_depth + 1]Pair = @splat(.{});
    var requests: [pairs.len]Request = undefined;
    var tickets: [pairs.len]Ticket = undefined;
    for (&pairs, &requests) |*pair, *req| req.* = try pair.attach(&s);
    for (0..caps.queue_depth) |i| tickets[i] = try s.submit(requests[i], ttl);
    const extra = requests[caps.queue_depth];
    try testing.expectError(error.Full, s.submit(extra, ttl));
    const first = try s.dispatch();
    try testing.expectEqualDeep(tickets[0], first.ticket);
    try testing.expectError(error.Full, s.submit(extra, ttl));
    try s.complete(try s.dma(first));
    try testing.expectError(error.Full, s.submit(extra, ttl));
    try expectOnly(&s, first.ticket, .completed);
    const wrapped = try s.submit(extra, ttl);
    tickets[caps.queue_depth] = wrapped;
    try testing.expectEqual(first.ticket.slot, wrapped.slot);
    try testing.expect(wrapped.generation > first.ticket.generation);
    for (1..tickets.len) |i| {
        const cmd = try s.dispatch();
        try testing.expectEqualDeep(tickets[i], cmd.ticket);
        try testing.expectEqualDeep(requests[i], cmd.request);
        try finish(&s, cmd);
    }
    try testing.expectError(error.Empty, s.dispatch());
    for (requests) |req| try detach(&s, req);
}

test "registrations reject bad lengths, misalignment and overlap but allow adjacency" {
    var s = try Session.init(first_epoch);
    var memory: [4 * unit]u8 align(unit) = @splat(0);
    try testing.expectError(error.InvalidLength, s.register(memory[0..0]));
    try testing.expectError(error.InvalidLength, s.register(memory[0 .. unit - 1]));
    try testing.expectError(error.Misaligned, s.register(memory[1..][0..unit]));
    const middle = try s.register(memory[unit .. 3 * unit]);
    try testing.expectError(error.Overlap, s.register(memory[unit .. 3 * unit]));
    try testing.expectError(error.Overlap, s.register(memory[0 .. 2 * unit]));
    try testing.expectError(error.Overlap, s.register(memory[2 * unit ..]));
    try testing.expectError(error.Overlap, s.register(memory[unit .. 2 * unit]));
    try testing.expectError(error.Overlap, s.register(&memory));
    const left = try s.register(memory[0..unit]);
    const right = try s.register(memory[3 * unit ..]);
    try s.unregister(middle);
    try s.unregister(left);
    try s.unregister(right);
}

test "registration capacity and handle reuse reject stale frees" {
    var s = try Session.init(first_epoch);
    var memory: [(caps.buffer_count + 1) * unit]u8 align(unit) = @splat(0);
    var ids: [caps.buffer_count]BufferId = undefined;
    for (&ids, 0..) |*id, i| id.* = try s.register(memory[i * unit ..][0..unit]);
    const extra = memory[caps.buffer_count * unit ..];
    try testing.expectError(error.Full, s.register(extra));
    try s.unregister(ids[0]);
    const fresh = try s.register(extra);
    try testing.expectError(error.InvalidBuffer, s.unregister(ids[0]));
    try s.unregister(fresh);
    try testing.expectError(error.InvalidBuffer, s.unregister(fresh));
    for (ids[1..]) |id| try s.unregister(id);
}

// A wire mutation must fail device validation with the same specific reason as
// a bad submission, without consuming the good command or writing any bytes.
fn rejectBoth(s: *Session, pair: *const Pair, good: Request, bad: Request, reason: Error) !void {
    try testing.expectError(reason, s.submit(bad, ttl));
    try testing.expectError(error.Empty, s.dispatch());
    const cmd = try start(s, good);
    try testing.expectError(reason, s.dma(.{ .ticket = cmd.ticket, .request = bad }));
    try pair.expectUntouched();
    try testing.expectError(error.Empty, s.poll());
    try finish(s, cmd);
    try detach(s, good);
}

fn rejectRange(src: usize, dst: usize, len: usize, reason: Error) !void {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const good = try pair.attach(&s);
    var bad = good;
    bad.src.offset = src;
    bad.dst.offset = dst;
    bad.len = len;
    try rejectBoth(&s, &pair, good, bad, reason);
}

test "host and device reject zero, partial and over-capability lengths" {
    try rejectRange(0, 0, 0, error.InvalidLength);
    try rejectRange(0, 0, unit - 1, error.InvalidLength);
    try rejectRange(0, 0, extent, error.InvalidLength);
}

test "host and device check both offsets for alignment, bounds and overflow" {
    const wrapping = std.math.maxInt(usize) - (unit - 1);
    try rejectRange(1, 0, unit, error.Misaligned);
    try rejectRange(0, 1, unit, error.Misaligned);
    try rejectRange(extent, 0, unit, error.OutOfBounds);
    try rejectRange(0, extent, unit, error.OutOfBounds);
    try rejectRange(extent - unit, 0, 2 * unit, error.OutOfBounds);
    try rejectRange(0, extent - unit, 2 * unit, error.OutOfBounds);
    try rejectRange(wrapping, 0, unit, error.Overflow);
    try rejectRange(0, wrapping, unit, error.Overflow);
}

test "host and device reject stale registrations and aliased transfers" {
    for (0..3) |case| {
        var s = try Session.init(first_epoch);
        var pair: Pair = .{};
        const stale = try s.register(&pair.input);
        try s.unregister(stale);
        const good = try pair.attach(&s);
        var bad = good;
        switch (case) {
            0 => bad.src.buffer = stale,
            1 => bad.dst.buffer = stale,
            else => bad.dst = bad.src,
        }
        try rejectBoth(&s, &pair, good, bad, if (case == 2) error.Overlap else error.InvalidBuffer);
    }
}

test "device cannot redirect a valid command to other registered bytes" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    var other: Pair = .{};
    const req = try pair.attach(&s);
    const spare = try other.attach(&s);
    const cmd = try start(&s, req);
    var forged = cmd;
    forged.request.dst.offset = 0;
    try testing.expectError(error.InvalidDescriptor, s.dma(forged));
    forged.request = spare;
    try testing.expectError(error.InvalidDescriptor, s.dma(forged));
    try pair.expectUntouched();
    try other.expectUntouched();
    try finish(&s, cmd);
    try detach(&s, req);
    try detach(&s, spare);
}

test "queued and dispatched buffers stay exclusive through final completion" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const req = try pair.attach(&s);
    const ticket = try s.submit(req, ttl);
    try expectHeld(&s, req, error.Busy);
    try testing.expectError(error.Busy, s.submit(req, ttl));
    try testing.expectError(error.InvalidTicket, s.dma(.{ .ticket = ticket, .request = req }));
    const cmd = try s.dispatch();
    try expectHeld(&s, req, error.Busy);
    try testing.expectError(error.InvalidTicket, s.complete(.{ .ticket = ticket, .len = req.len }));
    const reply = try s.dma(cmd);
    try expectHeld(&s, req, error.Busy);
    try s.complete(reply);
    try expectHeld(&s, req, error.Busy);
    try expectOnly(&s, ticket, .completed);
    try detach(&s, req);
}

test "epoch, slot and generation bind every DMA and reply" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const req = try pair.attach(&s);
    const cmd = try start(&s, req);
    try testing.expectEqual(@as(u64, first_epoch), cmd.ticket.epoch);
    var wrong = [_]Ticket{ cmd.ticket, cmd.ticket, cmd.ticket };
    wrong[0].epoch -= 1;
    wrong[1].slot = caps.queue_depth;
    wrong[2].generation +%= 1;
    for (wrong) |ticket| {
        try testing.expectError(error.InvalidTicket, s.dma(.{ .ticket = ticket, .request = req }));
        try testing.expectError(error.InvalidTicket, s.cancel(ticket));
    }
    try pair.expectUntouched();
    const reply = try s.dma(cmd);
    for (wrong) |ticket| try testing.expectError(error.InvalidTicket, s.complete(.{ .ticket = ticket, .len = reply.len }));
    try testing.expectError(error.Empty, s.poll());
    try s.complete(reply);
    try expectOnly(&s, cmd.ticket, .completed);
    try detach(&s, req);
}

test "duplicate DMA, malformed replies and repeated completion never retire twice" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const req = try pair.attach(&s);
    const cmd = try start(&s, req);
    const reply = try s.dma(cmd);
    try testing.expectError(error.InvalidTicket, s.dma(cmd));
    for ([_]usize{ 0, req.len - 1, req.len + unit }) |len|
        try testing.expectError(error.InvalidLength, s.complete(.{ .ticket = cmd.ticket, .len = len }));
    try testing.expectError(error.Empty, s.poll());
    try expectHeld(&s, req, error.Busy);
    try s.complete(reply);
    try testing.expectError(error.InvalidTicket, s.complete(reply));
    try testing.expectError(error.InvalidTicket, s.cancel(cmd.ticket));
    try s.advance(ttl);
    try expectOnly(&s, cmd.ticket, .completed);
    try expectObsolete(&s, cmd);
    try testing.expectError(error.Empty, s.poll());
    try detach(&s, req);
}

test "old DMA and replies cannot reach unregistered storage or a reused slot" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const old = try start(&s, try pair.attach(&s));
    try finish(&s, old);
    try detach(&s, old.request);
    @memset(&pair.output, untouched);
    try expectObsolete(&s, old);
    try pair.expectUntouched();
    const req = try pair.attach(&s);
    for (1..caps.queue_depth) |_| try finish(&s, try start(&s, req));
    @memset(&pair.output, untouched);
    const current = try start(&s, req);
    try testing.expectEqual(old.ticket.slot, current.ticket.slot);
    try testing.expect(current.ticket.generation > old.ticket.generation);
    try expectObsolete(&s, old);
    try pair.expectUntouched();
    const reply = try s.dma(current);
    try testing.expectError(error.InvalidTicket, s.complete(.{ .ticket = old.ticket, .len = req.len }));
    try s.complete(reply);
    try expectOnly(&s, current.ticket, .completed);
    try detach(&s, req);
}

test "out-of-order replies retire only the matching ticket" {
    var s = try Session.init(first_epoch);
    var a: Pair = .{};
    var b: Pair = .{};
    const first = try start(&s, try a.attach(&s));
    const second = try start(&s, try b.attach(&s));
    const pending = try s.dma(first);
    try finish(&s, second);
    try detach(&s, second.request);
    try expectHeld(&s, first.request, error.Busy);
    try s.complete(pending);
    try expectOnly(&s, first.ticket, .completed);
    try detach(&s, first.request);
}

test "queued cancellation and expiry release without device ownership" {
    var s = try Session.init(first_epoch);
    var a: Pair = .{};
    var b: Pair = .{};
    const req = try a.attach(&s);
    const other = try b.attach(&s);
    const cancelled = try s.submit(req, ttl);
    const expired = try s.submit(other, ttl);
    try s.cancel(cancelled);
    try expectOnly(&s, cancelled, .cancelled);
    try expectObsolete(&s, .{ .ticket = cancelled, .request = req });
    try s.advance(ttl - 1);
    try testing.expectError(error.Empty, s.poll());
    const next = try s.submit(req, ttl);
    try s.advance(1);
    try expectOnly(&s, expired, .timed_out);
    try expectObsolete(&s, .{ .ticket = expired, .request = other });
    try b.expectUntouched();
    try detach(&s, other);
    const cmd = try s.dispatch();
    try testing.expectEqualDeep(next, cmd.ticket);
    try finish(&s, cmd);
    try testing.expectError(error.Empty, s.dispatch());
    try detach(&s, req);
}

test "deadline and clock overflow leave accepted work intact" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const req = try pair.attach(&s);
    try s.advance(std.math.maxInt(u64) - 2);
    try testing.expectError(error.InvalidTimeout, s.submit(req, 0));
    try testing.expectError(error.Overflow, s.submit(req, 3));
    const ticket = try s.submit(req, 2);
    try testing.expectError(error.Overflow, s.advance(3));
    try s.advance(1);
    try testing.expectError(error.Empty, s.poll());
    try s.advance(1);
    try expectOnly(&s, ticket, .timed_out);
    try detach(&s, req);
}

fn expectQuarantine(s: *Session, pair: *Pair, cmd: Command) !void {
    try expectHeld(s, cmd.request, error.Quarantined);
    try testing.expectError(error.Quarantined, s.submit(cmd.request, ttl));
    try testing.expectError(error.Overlap, s.register(&pair.output));
    try testing.expectError(error.InvalidState, s.confirmTeardown(cmd.ticket.epoch));
    try s.shutdown();
    try expectHeld(s, cmd.request, error.Quarantined);
    try testing.expectError(error.InvalidState, s.reopen());
    try s.confirmTeardown(cmd.ticket.epoch);
    try detach(s, cmd.request);
    @memset(&pair.output, untouched);
    try expectObsolete(s, cmd);
    try pair.expectUntouched();
    try testing.expectError(error.Empty, s.poll());
}

test "in-flight cancellation rejects late DMA and requires teardown" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const cmd = try start(&s, try pair.attach(&s));
    try s.cancel(cmd.ticket);
    try expectObsolete(&s, cmd);
    try s.advance(ttl);
    try expectOnly(&s, cmd.ticket, .cancelled);
    try pair.expectUntouched();
    try expectQuarantine(&s, &pair, cmd);
}

test "timeout before DMA cannot release device storage" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const cmd = try start(&s, try pair.attach(&s));
    try s.advance(ttl - 1);
    try testing.expectError(error.Empty, s.poll());
    try s.advance(1);
    try expectOnly(&s, cmd.ticket, .timed_out);
    try expectObsolete(&s, cmd);
    try pair.expectUntouched();
    try expectQuarantine(&s, &pair, cmd);
}

test "late valid reply cannot undo cancellation or timeout after DMA" {
    for ([_]Outcome{ .cancelled, .timed_out }) |outcome| {
        var s = try Session.init(first_epoch);
        var pair: Pair = .{};
        const cmd = try start(&s, try pair.attach(&s));
        const late = try s.dma(cmd);
        if (outcome == .cancelled) try s.cancel(cmd.ticket) else try s.advance(ttl);
        try testing.expectError(error.InvalidTicket, s.complete(late));
        try expectOnly(&s, cmd.ticket, outcome);
        try testing.expectError(error.InvalidTicket, s.complete(late));
        try expectQuarantine(&s, &pair, cmd);
    }
}

// A simultaneous drain may publish its terminal events in either order.
fn expectDrain(s: *Session, a: Ticket, b: Ticket, outcome: Outcome) !void {
    const first = try s.poll();
    const second = try s.poll();
    try testing.expectEqual(outcome, first.outcome);
    try testing.expectEqual(outcome, second.outcome);
    if (first.ticket.slot == a.slot) {
        try testing.expectEqualDeep(a, first.ticket);
        try testing.expectEqualDeep(b, second.ticket);
    } else {
        try testing.expectEqualDeep(b, first.ticket);
        try testing.expectEqualDeep(a, second.ticket);
    }
    try testing.expectError(error.Empty, s.poll());
}

test "lost session resolves every ticket once and preserves earlier outcomes" {
    var s = try Session.init(first_epoch);
    var a: Pair = .{};
    var b: Pair = .{};
    var c: Pair = .{};
    const done = try start(&s, try a.attach(&s));
    try s.complete(try s.dma(done));
    const pending = try start(&s, try b.attach(&s));
    const late = try s.dma(pending);
    const queued = try c.attach(&s);
    const ticket = try s.submit(queued, ttl);
    try s.lose();
    try s.shutdown();
    try testing.expectError(error.InvalidTicket, s.complete(late));
    try testing.expectEqualDeep(Completion{ .ticket = done.ticket, .outcome = .completed }, try s.poll());
    try expectDrain(&s, pending.ticket, ticket, .lost);
    try testing.expectError(error.Closed, s.submit(queued, ttl));
    try testing.expectError(error.Empty, s.dispatch());
    try detach(&s, done.request);
    try detach(&s, queued);
    try expectHeld(&s, pending.request, error.Quarantined);
    try s.confirmTeardown(first_epoch);
    try detach(&s, pending.request);
    try c.expectUntouched();
}

test "shutdown drains and quarantines until matching teardown" {
    var s = try Session.init(first_epoch);
    var a: Pair = .{};
    var b: Pair = .{};
    var spare: Pair = .{};
    const pending = try start(&s, try a.attach(&s));
    const req = try b.attach(&s);
    const queued = try s.submit(req, ttl);
    try s.shutdown();
    try s.shutdown();
    try testing.expectError(error.Closed, s.register(&spare.output));
    try testing.expectError(error.Closed, s.submit(req, ttl));
    try testing.expectError(error.Empty, s.dispatch());
    try expectObsolete(&s, pending);
    try expectDrain(&s, pending.ticket, queued, .shutdown);
    try detach(&s, req);
    try testing.expectError(error.InvalidEpoch, s.confirmTeardown(first_epoch - 1));
    try expectHeld(&s, pending.request, error.Quarantined);
    try s.confirmTeardown(first_epoch);
    try detach(&s, pending.request);
    try expectObsolete(&s, pending);
    try a.expectUntouched();
    try b.expectUntouched();
    try testing.expectError(error.Empty, s.poll());
}

test "new epoch rejects old commands, registrations, replies and teardown" {
    var s = try Session.init(first_epoch);
    var pair: Pair = .{};
    const old = try start(&s, try pair.attach(&s));
    try s.lose();
    try testing.expectError(error.InvalidState, s.reopen());
    try s.confirmTeardown(first_epoch);
    try testing.expectError(error.InvalidState, s.reopen());
    try expectOnly(&s, old.ticket, .lost);
    try detach(&s, old.request);
    const next_epoch = try s.reopen();
    try testing.expect(next_epoch > old.ticket.epoch);
    const req = try pair.attach(&s);
    try testing.expectError(error.InvalidBuffer, s.submit(old.request, ttl));
    try testing.expectError(error.InvalidBuffer, s.unregister(old.request.dst.buffer));
    const current = try start(&s, req);
    try testing.expectEqual(next_epoch, current.ticket.epoch);
    try expectObsolete(&s, old);
    try pair.expectUntouched();
    const reply = try s.dma(current);
    try testing.expectError(error.InvalidTicket, s.complete(.{ .ticket = old.ticket, .len = req.len }));
    try s.complete(reply);
    try expectOnly(&s, current.ticket, .completed);
    const pending = try start(&s, req);
    try s.shutdown();
    try expectOnly(&s, pending.ticket, .shutdown);
    try testing.expectError(error.InvalidEpoch, s.confirmTeardown(first_epoch));
    try expectHeld(&s, req, error.Quarantined);
    try s.confirmTeardown(next_epoch);
    try detach(&s, req);
}

test "epoch exhaustion fails closed instead of reusing identity" {
    var s = try Session.init(std.math.maxInt(u64));
    try s.shutdown();
    try s.confirmTeardown(std.math.maxInt(u64));
    try testing.expectError(error.Overflow, s.reopen());
    var pair: Pair = .{};
    try testing.expectError(error.Closed, s.register(&pair.input));
}
