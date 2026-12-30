const std = @import("std");
const linux = std.os.linux;
const ipc = @import("ipc");
const chat = @import("../ai/omni_chat.zig");
const testing = std.testing;

// Exercise the real stream code without any listener, service account or
// exception to the production peer checks (including on root test hosts).
const Pair = struct {
    client: Channel,
    server: linux.fd_t,

    fn init() !Pair {
        var fds: [2]linux.fd_t = undefined;
        try testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, &fds));
        return .{ .client = .{ .fd = fds[0], .deadline = try nowMs() + 3000 }, .server = fds[1] };
    }

    fn deinit(self: Pair) void {
        self.client.close();
        _ = linux.close(self.server);
    }

    fn send(self: Pair, bytes: []const u8) !void {
        try testing.expectEqual(bytes.len, linux.write(self.server, bytes.ptr, bytes.len));
    }

    fn end(self: Pair) !void {
        try testing.expectEqual(0, linux.shutdown(self.server, linux.SHUT.WR));
    }

    fn json(self: Pair, text: []const u8) !void {
        var prefix: [4]u8 = undefined;
        std.mem.writeInt(u32, &prefix, @intCast(text.len), .big);
        try self.send(&prefix);
        try self.send(text);
    }

    fn part(self: Pair, id: []const u8, snapshot_id: []const u8, number: u64, final: bool) !void {
        const bytes = try ipc.encodeSnapshotFrame(testing.allocator, id, .{
            .snapshot_id = snapshot_id,
            .part = number,
            .final = final,
            .epoch = "boot",
            .revision = 7,
            .areas = if (number == 1) &.{.{ .id = "area", .name = "Fixture" }} else &.{},
        });
        defer testing.allocator.free(bytes);
        try self.send(bytes);
    }

    fn sent(self: Pair, buffer: []u8) ![]const u8 {
        const n = linux.read(self.server, buffer.ptr, buffer.len);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(n));
        return buffer[0..n];
    }
};

test "controller requires a non-root local peer; worker requires a separate protected owner" {
    const pair = try Pair.init();
    defer pair.deinit();
    try testing.expectEqual(linux.geteuid(), try peerUid(pair.client.fd));
    try testing.expectError(error.UntrustedPeer, authenticate(.controller, 0, 0, 0));
    try testing.expectError(error.UntrustedPeer, authenticate(.controller, 10, 10, 20));
    try testing.expectError(error.UntrustedPeer, authenticate(.controller, 10, 20, 20));
    try authenticate(.controller, 10, 10, 10);
    try testing.expectError(error.UntrustedPeer, authenticate(.worker, 10, 10, 10));
    try testing.expectError(error.UntrustedPeer, authenticate(.worker, 10, 20, 30));
    try authenticate(.worker, 10, 20, 20);
    try testing.expectError(error.UntrustedPeer, socketOwner(20, 0o770, 20, 0o660));
    try testing.expectError(error.UntrustedPeer, socketOwner(20, 0o750, 30, 0o660));
    try testing.expectError(error.UntrustedPeer, socketOwner(20, 0o750, 20, 0o666));
    try testing.expectEqual(20, try socketOwner(20, 0o750, 20, 0o770));
}

test "one snapshot request returns only the complete correlated projection" {
    const pair = try Pair.init();
    defer pair.deinit();
    try pair.part("req", "s", 1, false);
    try pair.part("req", "s", 2, true);
    var result = try pair.client.snapshot(testing.allocator, "req");
    defer result.deinit();
    const state = result.current().?;
    try testing.expectEqual(7, state.revision);
    try testing.expectEqualStrings("Fixture", state.areas[0].name);
    var buf: [1024]u8 = undefined;
    const wire = try pair.sent(&buf);
    try testing.expectEqual(wire.len - 4, std.mem.readInt(u32, wire[0..4], .big));
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const sent = try ipc.parseEnvelope(arena.allocator(), wire[4..]);
    try testing.expectEqualStrings("req", sent.request_id);
    try testing.expect(sent.body == .snapshot and sent.body.snapshot.final);
    try testing.expect(!std.mem.startsWith(u8, sent.body.snapshot.snapshot_id, "poll:"));
}

test "missing, reordered, restarted, foreign and too many snapshot parts never commit" {
    for (0..5) |scenario| {
        const pair = try Pair.init();
        defer pair.deinit();
        try pair.part("req", "s", 1, false);
        switch (scenario) {
            0 => try pair.end(),
            1 => try pair.part("req", "s", 3, true),
            2 => try pair.part("req", "other", 1, true),
            3 => try pair.part("other", "s", 2, true),
            else => for (2..10) |n| try pair.part("req", "s", n, n == 9),
        }
        const expected = switch (scenario) {
            0 => error.Disconnected,
            4 => error.TooLarge,
            else => error.InvalidResponse,
        };
        try testing.expectError(expected, pair.client.snapshot(testing.allocator, "req"));
    }
}

test "controller request admits list, not patches or simulated results, and correlates acknowledgements" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const pair = try Pair.init();
    defer pair.deinit();
    const patch =
        \\{"action":"patch","instance_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","patch":{"enabled":false}}
    ;
    try testing.expectError(error.InvalidRequest, pair.client.request(alloc, "req", .instances, patch));
    try testing.expectError(error.InvalidRequest, pair.client.request(alloc, "req", .rules, "{\"action\":\"list\",\"rules\":[],\"revisions\":{}}"));
    try testing.expectError(error.InvalidRequest, pair.client.request(alloc, "req", .setup, "{}"));
    try pair.json(
        \\{"v":1,"kind":"instances","request_id":"req","body":{"action":"list","instances":[]}}
    );
    const result = try pair.client.request(alloc, "req", .instances, "{\"action\":\"list\"}");
    try testing.expect(result.instances == .list_result);
    var buf: [512]u8 = undefined;
    const wire = try pair.sent(&buf);
    try testing.expectEqual(wire.len - 4, std.mem.readInt(u32, wire[0..4], .big));
    const sent = try ipc.parseEnvelope(alloc, wire[4..]);
    try testing.expectEqualStrings("req", sent.request_id);
    try testing.expect(sent.body.instances == .list);
    try pair.json(
        \\{"v":1,"kind":"commands","request_id":"req2","body":{"action":"status","command_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","status":"confirmed"}}
    );
    try testing.expectError(error.InvalidResponse, pair.client.request(alloc, "req2", .commands,
        \\{"action":"status","command_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
    ));
}

test "device rename admits only a matching controller receipt" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const pair = try Pair.init();
    defer pair.deinit();
    const request =
        \\{"action":"rename_device","device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expected_epoch":"boot","expected_name":"Lamp","name":"Reading lamp"}
    ;
    const receipt =
        \\{"action":"renamed_device","device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Reading lamp"}
    ;
    const prefix = "{\"v\":1,\"kind\":\"instances\",\"request_id\":\"req\",\"body\":";
    try testing.expectError(error.InvalidRequest, pair.client.request(alloc, "req", .instances, receipt));
    try pair.json(prefix ++ receipt ++ "}");
    const result = try pair.client.request(alloc, "req", .instances, request);
    try testing.expectEqualStrings("Reading lamp", result.instances.renamed_device.name);
    for ([_][]const u8{
        prefix ++ "{\"action\":\"renamed_device\",\"device_id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"name\":\"Reading lamp\"}}",
        prefix ++ "{\"action\":\"renamed_device\",\"device_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"name\":\"Wrong\"}}",
        prefix ++ "{\"action\":\"list\",\"instances\":[]}}",
    }) |wrong| {
        try pair.json(wrong);
        try testing.expectError(error.InvalidResponse, pair.client.request(alloc, "req", .instances, request));
    }
}

test "controller rejects truncated, oversized, malformed and expired exchanges" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    for (0..4) |scenario| {
        var pair = try Pair.init();
        defer pair.deinit();
        switch (scenario) {
            0 => try pair.send("\x00\x00\x00\x02{"),
            1 => try pair.send("\x00\x04\x00\x01"),
            2 => try pair.json("{}"),
            else => pair.client.deadline = 0,
        }
        try pair.end();
        const expected = switch (scenario) {
            0 => error.Disconnected,
            1 => error.TooLarge,
            2 => error.InvalidResponse,
            else => error.Timeout,
        };
        try testing.expectError(expected, pair.client.request(arena.allocator(), "req", .rules, "{\"action\":\"list\"}"));
    }
}

const test_banner = chat.resident_greeting;
const test_turn: chat.ToolTurn = .{ .system = "policy", .user = "one turn" };

test "worker probe sends no prompt; one turn preserves embedded prompts and final queued bytes" {
    const probe = try Pair.init();
    defer probe.deinit();
    try probe.send(test_banner);
    try probe.end();
    try probe.client.probe();
    var buf: [512]u8 = undefined;
    try testing.expectEqualStrings("/exit\n", try probe.sent(&buf));
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const pair = try Pair.init();
    defer pair.deinit();
    try pair.send(test_banner ++ " private\n> still private ");
    try pair.send("水\n> ");
    try pair.end();
    const line = try test_turn.encode(arena.allocator());
    const reply = try pair.client.complete(arena.allocator(), line);
    try testing.expectEqualStrings(" private\n> still private 水", reply);
    try testing.expectEqualStrings(try std.fmt.allocPrint(arena.allocator(), "{s}\n/exit\n", .{line}), try pair.sent(&buf));
}

test "private worker returns native call markup unchanged" {
    const pair = try Pair.init();
    defer pair.deinit();
    const raw = "<tool_call>\n<function=get_home_health>\n</function>\n</tool_call>";
    try pair.send(test_banner ++ raw ++ "\n> ");
    try pair.end();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var turn = test_turn;
    turn.tools_json = "[{\"name\":\"get_home_health\"}]";
    try testing.expectEqualStrings(raw, try pair.client.complete(a, try turn.encode(a)));
    var buf: [512]u8 = undefined;
    const wire = try pair.sent(&buf);
    const line = std.mem.cutSuffix(u8, wire, "\n/exit\n") orelse return error.InvalidRequest;
    const parsed = try chat.ToolTurn.parse(a, line);
    try testing.expectEqualStrings(turn.tools_json.?, parsed.tools_json.?);
    try testing.expectEqualStrings(turn.user, parsed.user);
}

test "legacy worker waiting for input fails closed without receiving a private byte" {
    const pair = try Pair.init();
    defer pair.deinit();
    try pair.send("LFM3-Omni (Hexagon INT8 prefill)  /help  /clear  /exit\n> ");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const line = try test_turn.encode(arena.allocator());
    try testing.expectError(error.IncompatibleWorker, pair.client.complete(arena.allocator(), line));
    var byte: [1]u8 = undefined;
    try testing.expectEqual(linux.E.AGAIN, linux.errno(linux.read(pair.server, &byte, byte.len)));
}

test "worker blocks bad framing, terminal controls and interrupted diagnostics" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{
        test_banner ++ "truncated",
        test_banner ++ "\n> ",
        test_banner ++ "private\x1b[0m\n> ",
        test_banner ++ "private\xc2\x9b\n> ",
        test_banner ++ "private\xff\n> ",
        test_banner ++ "private\nInvalid model response.\n> ",
        test_banner ++ "private\nModel response too long.\n> ",
    }) |bytes| {
        const pair = try Pair.init();
        defer pair.deinit();
        try pair.send(bytes);
        try pair.end();
        try testing.expectError(error.InvalidResponse, pair.client.complete(arena.allocator(), try test_turn.encode(arena.allocator())));
    }
}

test "worker accepts exactly the reply budget and never truncates an oversized response" {
    const text: [max_reply_bytes + 1]u8 = @splat('x');
    for (0..2) |extra| {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const pair = try Pair.init();
        defer pair.deinit();
        try pair.send(test_banner);
        try pair.send(text[0 .. max_reply_bytes + extra]);
        try pair.send("\n> ");
        try pair.end();
        const reply = pair.client.complete(arena.allocator(), try test_turn.encode(arena.allocator()));
        if (extra == 0) {
            try testing.expectEqualStrings(text[0..max_reply_bytes], try reply);
        } else {
            try testing.expectError(error.TooLarge, reply);
        }
    }
}

const Allocator = std.mem.Allocator;
const Endpoint = enum { controller, worker };
const ipc_timeout_ms = 3000;
const inference_timeout_ms = 130_000;
const max_snapshot_parts = 8;
const max_reply_bytes = 64 * 1024;
const trailer = "\n> ";

pub const Link = struct {
    controller: []const u8 = "/run/homed/local.sock",
    worker: []const u8 = @import("../ai/omni_service.zig").socket_path,

    pub fn check(self: Link) !void {
        const controller = try Channel.connect(.controller, self.controller, ipc_timeout_ms);
        controller.close();
        const worker = try Channel.connect(.worker, self.worker, ipc_timeout_ms);
        defer worker.close();
        try worker.probe();
    }

    pub fn snapshot(self: Link, allocator: Allocator) !ipc.SnapshotStager {
        const channel = try Channel.connect(.controller, self.controller, ipc_timeout_ms);
        defer channel.close();
        var id: [32]u8 = undefined;
        return channel.snapshot(allocator, requestId(&id));
    }

    pub fn request(self: Link, arena: Allocator, kind: ipc.EnvelopeKind, body_json: []const u8) !ipc.Body {
        const channel = try Channel.connect(.controller, self.controller, ipc_timeout_ms);
        defer channel.close();
        var id: [32]u8 = undefined;
        return channel.request(arena, requestId(&id), kind, body_json);
    }

    pub fn complete(self: Link, arena: Allocator, turn: chat.ToolTurn) ![]const u8 {
        const line = try turn.encode(arena);
        const channel = try Channel.connect(.worker, self.worker, inference_timeout_ms);
        defer channel.close();
        return channel.complete(arena, line);
    }
};

// Correlation only. The command's durable idempotency key lives in its body.
var sequence: std.atomic.Value(u64) = .init(1);

fn requestId(buf: *[32]u8) []const u8 {
    return std.fmt.bufPrint(buf, "agent-{d}", .{sequence.fetchAdd(1, .monotonic)}) catch unreachable;
}

fn nowMs() !u64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS) return error.ClockFailed;
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

fn peerUid(fd: linux.fd_t) !u32 {
    const Credentials = extern struct { pid: i32, uid: u32, gid: u32 };
    var peer: Credentials = undefined;
    var len: linux.socklen_t = @sizeOf(Credentials);
    const rc = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, @ptrCast(&peer), &len);
    if (linux.errno(rc) != .SUCCESS or len != @sizeOf(Credentials)) return error.UntrustedPeer;
    return peer.uid;
}

fn authenticate(endpoint: Endpoint, caller: u32, owner: u32, peer: u32) !void {
    if (caller == 0 or peer == 0 or peer != owner) return error.UntrustedPeer;
    if ((endpoint == .controller) != (peer == caller)) return error.UntrustedPeer;
}

fn socketOwner(dir_uid: u32, dir_mode: u16, uid: u32, mode: u16) !u32 {
    // Both service sockets deliberately permit group connect, never group
    // replacement. Only the service can change the name in its directory.
    if (dir_mode & 0o022 != 0 or mode & 0o002 != 0 or dir_uid != uid) return error.UntrustedPeer;
    return uid;
}

fn metadata(path: [*:0]const u8) !linux.Statx {
    var st: linux.Statx = undefined;
    const mask = linux.STATX{ .TYPE = true, .MODE = true, .UID = true };
    if (linux.errno(linux.statx(linux.AT.FDCWD, path, linux.AT.SYMLINK_NOFOLLOW, mask, &st)) != .SUCCESS)
        return error.Unavailable;
    if (!st.mask.TYPE or !st.mask.MODE or !st.mask.UID) return error.UntrustedPeer;
    return st;
}

fn runtimeOwner(path: [:0]u8) !u32 {
    // Only /run/<service>/<socket>. Check each component without following
    // symlinks, starting with the root-owned, non-replaceable ancestor.
    const rest = std.mem.cutPrefix(u8, path, "/run/") orelse return error.UntrustedPeer;
    const split = std.mem.findScalar(u8, rest, '/') orelse return error.UntrustedPeer;
    if (split == 0 or rest[0] == '.' or split + 1 == rest.len or
        std.mem.findScalar(u8, rest[split + 1 ..], '/') != null) return error.UntrustedPeer;
    const run = try metadata("/run");
    if (!linux.S.ISDIR(run.mode) or run.uid != 0 or run.mode & 0o022 != 0) return error.UntrustedPeer;
    const dir = blk: {
        const index = "/run/".len + split;
        path[index] = 0;
        defer path[index] = '/';
        break :blk try metadata(path.ptr);
    };
    if (!linux.S.ISDIR(dir.mode)) return error.UntrustedPeer;
    const socket = try metadata(path.ptr);
    if (!linux.S.ISSOCK(socket.mode)) return error.UntrustedPeer;
    return socketOwner(dir.uid, dir.mode, socket.uid, socket.mode);
}

// One nonblocking Unix stream and one absolute deadline per operation. In
// particular, no reconnect or replay after a potentially accepted command.
const Channel = struct {
    fd: linux.fd_t,
    deadline: u64,

    fn connect(endpoint: Endpoint, path: []const u8, timeout_ms: u64) !Channel {
        const deadline = try nowMs() + timeout_ms;
        const caller = linux.getuid();
        if (caller == 0 or caller != linux.geteuid()) return error.UntrustedPeer;
        var address: linux.sockaddr.un = undefined;
        if (path.len >= address.path.len or std.mem.findScalar(u8, path, 0) != null) return error.UntrustedPeer;
        address.family = linux.AF.UNIX;
        @memcpy(address.path[0..path.len], path);
        address.path[path.len] = 0;
        const owner = try runtimeOwner(address.path[0..path.len :0]);
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
        if (linux.errno(rc) != .SUCCESS) return error.Unavailable;
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        const len = @offsetOf(linux.sockaddr.un, "path") + path.len + 1;
        if (linux.errno(linux.connect(fd, @ptrCast(&address), @intCast(len))) != .SUCCESS) return error.Unavailable;
        try authenticate(endpoint, caller, owner, try peerUid(fd));
        return .{ .fd = fd, .deadline = deadline };
    }

    fn close(self: Channel) void {
        _ = linux.close(self.fd);
    }

    fn wait(self: Channel, events: i16) !void {
        var fds = [_]linux.pollfd{.{ .fd = self.fd, .events = events, .revents = 0 }};
        while (true) {
            const remaining = self.deadline -| try nowMs();
            if (remaining == 0) return error.Timeout;
            const rc = linux.poll(&fds, 1, @intCast(remaining));
            switch (linux.errno(rc)) {
                .INTR => continue,
                .SUCCESS => {
                    if (rc == 0) return error.Timeout;
                    return;
                },
                else => return error.Disconnected,
            }
        }
    }

    fn send(self: Channel, bytes: []const u8) !void {
        var offset: usize = 0;
        while (offset < bytes.len) {
            try self.wait(linux.POLL.OUT);
            const n = linux.sendto(self.fd, bytes[offset..].ptr, bytes.len - offset, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(n)) {
                .INTR, .AGAIN => continue,
                .SUCCESS => {
                    if (n == 0) return error.Disconnected;
                    offset += n;
                },
                else => return error.Disconnected,
            }
        }
    }

    fn read(self: Channel, buf: []u8) !usize {
        while (true) {
            // HUP may coexist with the final reply; only recv returning 0 is EOF.
            try self.wait(linux.POLL.IN);
            const n = linux.recvfrom(self.fd, buf.ptr, buf.len, linux.MSG.DONTWAIT, null, null);
            switch (linux.errno(n)) {
                .INTR, .AGAIN => continue,
                .SUCCESS => return n,
                else => return error.Disconnected,
            }
        }
    }

    fn readExact(self: Channel, buf: []u8) !void {
        var offset: usize = 0;
        while (offset < buf.len) {
            const n = try self.read(buf[offset..]);
            if (n == 0) return error.Disconnected;
            offset += n;
        }
    }

    fn receive(self: Channel, arena: Allocator, id: []const u8) !ipc.Body {
        var prefix: [4]u8 = undefined;
        try self.readExact(&prefix);
        const len = std.mem.readInt(u32, &prefix, .big);
        if (len == 0) return error.InvalidResponse;
        if (len > ipc.max_frame_bytes) return error.TooLarge;
        const bytes = try arena.alloc(u8, len);
        try self.readExact(bytes);
        const reply = ipc.parseEnvelope(arena, bytes) catch return error.InvalidResponse;
        if (!std.mem.eql(u8, reply.request_id, id)) return error.InvalidResponse;
        return reply.body;
    }

    fn snapshot(self: Channel, allocator: Allocator, id: []const u8) !ipc.SnapshotStager {
        const frame = try ipc.encodeSnapshotFrame(allocator, id, .{
            .snapshot_id = id,
            .part = 1,
            .final = true,
            .epoch = "local",
            .revision = 0,
        });
        defer allocator.free(frame);
        try self.send(frame);
        var result = ipc.SnapshotStager.init(allocator);
        errdefer result.deinit();
        for (1..max_snapshot_parts + 1) |number| {
            var scratch = std.heap.ArenaAllocator.init(allocator);
            defer scratch.deinit();
            const body = try self.receive(scratch.allocator(), id);
            // A stager can restart on a new snapshot. This single request cannot.
            if (body != .snapshot or body.snapshot.part != number) return error.InvalidResponse;
            if (try result.apply(body.snapshot) == .committed) {
                try validateTargets(scratch.allocator(), result.current().?);
                return result;
            }
        }
        return error.TooLarge;
    }

    fn request(self: Channel, arena: Allocator, id: []const u8, kind: ipc.EnvelopeKind, json: []const u8) !ipc.Body {
        const limit = switch (kind) {
            .command, .commands => ipc.max_command_frame_bytes,
            .instances, .rules => ipc.max_frame_bytes,
            else => return error.InvalidRequest,
        };
        if (json.len > limit) return error.TooLarge;
        const frame = try std.fmt.allocPrint(arena, "\x00\x00\x00\x00{{\"v\":1,\"kind\":\"{s}\",\"request_id\":\"{s}\",\"body\":{s}}}", .{ @tagName(kind), id, json });
        if (frame.len - 4 > limit) return error.TooLarge;
        const outgoing = ipc.parseEnvelope(arena, frame[4..]) catch return error.InvalidRequest;
        if (outgoing.trace_context != null or !allowed(outgoing.body)) return error.InvalidRequest;
        std.mem.writeInt(u32, frame[0..4], @intCast(frame.len - 4), .big);
        try self.send(frame);
        const reply = try self.receive(arena, id);
        if (!matches(outgoing.body, reply)) return error.InvalidResponse;
        return reply;
    }

    fn greet(self: Channel) !void {
        // A legacy worker waits for input after its shorter greeting. Compare
        // each chunk before waiting for more, and never write on a mismatch.
        var bytes: [chat.resident_greeting.len]u8 = undefined;
        var used: usize = 0;
        while (used < bytes.len) {
            const n = try self.read(bytes[used..]);
            if (n == 0) return error.InvalidResponse;
            if (!std.mem.eql(u8, bytes[used..][0..n], chat.resident_greeting[used..][0..n])) return error.IncompatibleWorker;
            used += n;
        }
    }

    fn probe(self: Channel) !void {
        try self.greet();
        try self.send("/exit\n");
        var extra: [1]u8 = undefined;
        if (try self.read(&extra) != 0) return error.InvalidResponse;
    }

    fn complete(self: Channel, arena: Allocator, line: []const u8) ![]const u8 {
        try self.greet();
        try self.send(line);
        try self.send("\n/exit\n");
        const buf = try arena.alloc(u8, max_reply_bytes + trailer.len + 1);
        var used: usize = 0;
        while (true) {
            const n = try self.read(buf[used..]);
            if (n == 0) break;
            used += n;
            if (used == buf.len) return error.TooLarge;
        }
        const reply = std.mem.cutSuffix(u8, buf[0..used], trailer) orelse return error.InvalidResponse;
        if (std.mem.trim(u8, reply, &std.ascii.whitespace).len == 0 or !chat.safeText(reply)) return error.InvalidResponse;
        // omni_chat uses the same stream for diagnostics, including after a
        // partial generation. Never allow that partial text to become a tool call.
        const last = if (std.mem.findScalarLast(u8, reply, '\n')) |i| reply[i + 1 ..] else reply;
        for ([_][]const u8{
            "Invalid prompt.",
            "Context limit reached. Try a shorter prompt or /clear.",
            "Invalid model response.",
            "Model response too long.",
        }) |diagnostic| {
            if (std.mem.eql(u8, last, diagnostic)) return error.InvalidResponse;
        }
        return reply;
    }
};

fn validateTargets(arena: Allocator, state: *const ipc.SnapshotState) !void {
    var targets: std.StringHashMapUnmanaged([]const u8) = .empty;
    for (state.descriptors) |descriptor| {
        if (descriptor.target.len != 32) return error.InvalidResponse;
        for (descriptor.target) |ch| switch (ch) {
            'a'...'f', '0'...'9' => {},
            else => return error.InvalidResponse,
        };
        const entry = try targets.getOrPut(arena, descriptor.target);
        if (entry.found_existing) return error.InvalidResponse;
        entry.value_ptr.* = descriptor.device_id;
    }
    for (state.observations) |observation| {
        const entry = targets.fetchRemove(observation.target) orelse return error.InvalidResponse;
        if (!std.mem.eql(u8, observation.device_id, entry.value)) return error.InvalidResponse;
    }
}

fn allowed(body: ipc.Body) bool {
    return switch (body) {
        .command => true,
        .commands => |op| op == .status,
        .instances => |op| op == .list or op == .rename_device,
        .rules => |op| op == .list or op == .put or op == .delete,
        else => false,
    };
}

fn matches(sent: ipc.Body, reply: ipc.Body) bool {
    if (reply == .@"error") return std.meta.stringToEnum(ipc.ErrorCode, reply.@"error".code) != null;
    return switch (sent) {
        .command => |op| reply == .result and std.mem.eql(u8, op.command_id, reply.result.command_id),
        .commands => |op| reply == .commands and reply.commands == .status_result and
            std.mem.eql(u8, op.status.command_id, reply.commands.status_result.command_id),
        .instances => |op| reply == .instances and switch (op) {
            .list => reply.instances == .list_result,
            .rename_device => |rename| reply.instances == .renamed_device and
                std.mem.eql(u8, rename.device_id, reply.instances.renamed_device.device_id) and
                std.mem.eql(u8, rename.name, reply.instances.renamed_device.name),
            else => false,
        },
        .rules => |op| reply == .rules and switch (op) {
            .list => reply.rules == .list_result,
            .put => |put| reply.rules == .put_result and reply.rules.put_result.revision == put.expected_revision + 1 and
                std.mem.eql(u8, put.rule, reply.rules.put_result.rule),
            .delete => |del| reply.rules == .delete_result and std.mem.eql(u8, del.rule_id, reply.rules.delete_result.rule_id),
            else => false,
        },
        else => false,
    };
}
