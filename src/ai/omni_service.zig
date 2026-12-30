//! One local terminal at a time shares the loaded model, never the conversation.
const std = @import("std");
const linux = std.os.linux;
const chat = @import("omni_chat.zig");
const testing = std.testing;

pub const socket_path = "/run/homed-assistant/agent.sock";
const Notify = *const fn (c_int, [*:0]const u8) callconv(.c) c_int;
var stop_fd: std.atomic.Value(linux.fd_t) = .init(-1);

fn stop(_: std.posix.SIG) callconv(.c) void {
    // A shutdown signal can land on any of the generator's threads.
    const one: u64 = 1;
    _ = linux.write(stop_fd.load(.acquire), std.mem.asBytes(&one), @sizeOf(u64));
}

/// Called only after a successful, non-retained Hexagon startup turn.
pub fn run(io: std.Io, runtime_dir: []const u8, session: anytype) !void {
    var systemd = try std.DynLib.open("libsystemd.so.0");
    defer systemd.close();
    const notify = systemd.lookup(Notify, "sd_notify") orelse return error.NotificationFailed;
    const event = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    if (linux.errno(event) != .SUCCESS) return error.WakeFailed;
    const wake: linux.fd_t = @intCast(event);
    defer _ = linux.close(wake);
    stop_fd.store(wake, .release);
    defer stop_fd.store(-1, .release);
    const action: std.posix.Sigaction = .{
        .handler = .{ .handler = stop },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.TERM, &action, null);
    std.posix.sigaction(.INT, &action, null);

    // systemd owns and removes the private runtime directory, even on a crash.
    // Never unlink an existing socket to steal another worker's listener.
    var buf: [std.Io.net.UnixAddress.max_len]u8 = undefined;
    const path = try std.fmt.bufPrint(&buf, "{s}/agent.sock", .{runtime_dir});
    const address = try std.Io.net.UnixAddress.init(path);
    var listener = try address.listen(io, .{ .kernel_backlog = 1 });
    defer listener.deinit(io);
    defer std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    if (notify(0, "READY=1\nSTATUS=LFM3-Omni-2B ready on Hexagon (INT8 prefill verified)") <= 0)
        return error.NotificationFailed;
    var server: Server = .{ .io = io, .wake = wake, .notify = notify };
    while (try server.wait(listener.socket.handle, false)) {
        const client = listener.accept(io) catch |err| switch (err) {
            error.ConnectionAborted, error.WouldBlock => continue,
            else => return err,
        };
        defer client.close(io);
        server.serveClient(client.socket.handle, session) catch |err| switch (err) {
            // A peer can leave mid-token. The native adapter then marks its
            // transport unavailable. Re-admit only a still-healthy generator.
            error.TransportFailure => _ = try session.inference.healthCheck(),
            else => return err,
        };
    }
}

const Server = struct {
    io: std.Io,
    wake: linux.fd_t = -1,
    notify: ?Notify = null,
    last_ping: ?std.Io.Timestamp = null,

    // No independent heartbeat thread: a stuck generation must trip systemd's
    // watchdog. The 120s native deadline fits inside its 180s grace period.
    fn heartbeat(self: *Server) !void {
        const notify = self.notify orelse return;
        const now = std.Io.Clock.awake.now(self.io);
        if (self.last_ping) |last| {
            if (last.durationTo(now).nanoseconds < 20 * std.time.ns_per_s) return;
        }
        if (notify(0, "WATCHDOG=1") <= 0) return error.NotificationFailed;
        self.last_ping = now;
    }

    fn wait(self: *Server, fd: linux.fd_t, client: bool) !bool {
        var fds = [_]linux.pollfd{
            .{ .fd = self.wake, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 },
        };
        var idle: usize = 0;
        while (true) {
            try self.heartbeat();
            const rc = linux.poll(&fds, fds.len, 20_000);
            switch (linux.errno(rc)) {
                .INTR => continue,
                .SUCCESS => {},
                else => return error.PollFailed,
            }
            if (fds[0].revents != 0) return false;
            if (fds[1].revents != 0) return true;
            idle += 1;
            if (client and idle == 6) return false;
        }
    }

    fn serveClient(self: *Server, fd: linux.fd_t, session: anytype) !void {
        defer session.clear();
        var input: [chat.max_prompt_bytes + 2]u8 = undefined;
        var output: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &input);
        defer std.crypto.secureZero(u8, &output);
        var peer: Peer = .{
            .server = self,
            .fd = fd,
            .reader = .{ .vtable = &.{ .stream = Peer.read }, .buffer = &input, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = Peer.write }, .buffer = &output },
        };
        chat.runResident(&peer.reader, &peer.writer, session) catch |err| switch (err) {
            error.ReadFailed, error.WriteFailed => {},
            else => return err,
        };
    }
};

const Peer = struct {
    server: *Server,
    fd: linux.fd_t,
    reader: std.Io.Reader,
    writer: std.Io.Writer,

    fn read(r: *std.Io.Reader, out: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *Peer = @alignCast(@fieldParentPtr("reader", r));
        const dest = limit.slice(try out.writableSliceGreedy(1));
        while (self.server.wait(self.fd, true) catch return error.ReadFailed) {
            const n = linux.recvfrom(self.fd, dest.ptr, dest.len, linux.MSG.DONTWAIT, null, null);
            switch (linux.errno(n)) {
                .INTR, .AGAIN => continue,
                .SUCCESS => {
                    if (n == 0) return error.EndOfStream;
                    out.advance(n);
                    return n;
                },
                else => return error.ReadFailed,
            }
        }
        // On timeout or shutdown, discard an incomplete line rather than
        // interpreting it as an EOF-terminated prompt.
        return error.ReadFailed;
    }

    fn write(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *Peer = @alignCast(@fieldParentPtr("writer", w));
        self.server.heartbeat() catch return error.WriteFailed;
        const result = self.server.io.operateTimeout(.{ .net_write = .{
            .socket_handle = self.fd,
            .header = w.buffered(),
            .data = data,
            .splat = splat,
        } }, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } }) catch return error.WriteFailed;
        const n = result.net_write catch return error.WriteFailed;
        if (n == 0) return error.WriteFailed;
        return w.consume(n);
    }
};

const Fixture = struct {
    turns: usize = 0,

    pub fn respond(self: *Fixture, text: []const u8, out: *std.Io.Writer) !void {
        if (std.mem.eql(u8, text, "stall")) return error.Timeout;
        if (std.mem.eql(u8, text, "lost")) return error.AdapterUnavailable;
        self.turns += 1;
        try out.print("reply {d}", .{self.turns});
    }

    pub fn respondTools(_: *Fixture, turn: chat.ToolTurn, out: *std.Io.Writer) !void {
        if (!std.mem.eql(u8, turn.system, "policy") or !std.mem.eql(u8, turn.user, "私の家")) return error.InvalidRequest;
        if (turn.tools_json == null) return out.writeAll("plain");
        try out.print("results: {d}", .{turn.results.len});
    }

    pub fn clear(self: *Fixture) void {
        self.turns = 0;
    }

    fn exchange(self: *Fixture, input: []const u8, output: []u8) ![]const u8 {
        var pair: [2]linux.fd_t = undefined;
        try testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair));
        defer _ = linux.close(pair[0]);
        defer _ = linux.close(pair[1]);
        try testing.expectEqual(input.len, linux.write(pair[0], input.ptr, input.len));
        try testing.expectEqual(0, linux.shutdown(pair[0], linux.SHUT.WR));
        var server: Server = .{ .io = testing.io };
        try server.serveClient(pair[1], self);
        const n = linux.recvfrom(pair[0], output.ptr, output.len, linux.MSG.DONTWAIT, null, null);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(n));
        return output[0..n];
    }
};

test "resident assistant keeps turns on one connection but clears them on exit and EOF" {
    var session: Fixture = .{};
    var buffer: [1024]u8 = undefined;
    const first = try session.exchange("private\nfollow-up\n/exit\nignored\n", &buffer);
    try testing.expect(std.mem.find(u8, first, "reply 1\n> reply 2\n") != null);
    try testing.expect(std.mem.find(u8, first, "private") == null);
    const second = try session.exchange("bad\xff\nnew\n", &buffer);
    try testing.expect(std.mem.find(u8, second, "valid UTF-8") != null);
    try testing.expect(std.mem.find(u8, second, "reply 1\n") != null);
    try testing.expectEqual(0, session.turns);
}

test "resident dispatch is stateless and invalid private frames never become ordinary prompts" {
    const tools = "[{\"name\":\"inspect\"}]";
    const result: chat.ToolResult = .{ .calls_json = "[{\"name\":\"inspect\",\"arguments\":{}}]", .text = "private result" };
    var turn: chat.ToolTurn = .{ .system = "policy", .user = "私の家", .tools_json = tools, .results = &.{result} };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const replay = try turn.encode(a);
    turn.results = &.{};
    const fresh = try turn.encode(a);
    turn.tools_json = null;
    const recovery = try turn.encode(a);
    const input = try std.fmt.allocPrint(a, "{s}\n/tools-v1 {{\"bad\":\"private\"}}\n{s}\n{s}\nordinary\n/exit\n", .{ replay, fresh, recovery });
    var session: Fixture = .{};
    var buffer: [1024]u8 = undefined;
    try testing.expectEqualStrings(chat.resident_greeting ++ "results: 1\n> Invalid prompt.\n> results: 0\n> plain\n> reply 1\n> ", try session.exchange(input, &buffer));
}

test "a detached client does not kill the worker, a stalled or failed model does" {
    var session: Fixture = .{};
    var pair: [2]linux.fd_t = undefined;
    try testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair));
    defer _ = linux.close(pair[1]);
    _ = linux.close(pair[0]);
    var server: Server = .{ .io = testing.io };
    try server.serveClient(pair[1], &session);
    var buffer: [512]u8 = undefined;
    try testing.expectError(error.Timeout, session.exchange("one\nstall\n", &buffer));
    try testing.expectEqual(0, session.turns);
    try testing.expectError(error.AdapterUnavailable, session.exchange("lost\n", &buffer));
    const next = try session.exchange("ok\n", &buffer);
    try testing.expect(std.mem.find(u8, next, "reply 1\n") != null);
}

test "stop wakes an idle listener and drops even an already readable client prompt" {
    const wake = linux.eventfd(1, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(wake));
    var server: Server = .{ .io = testing.io, .wake = @intCast(wake) };
    defer _ = linux.close(server.wake);
    var pair: [2]linux.fd_t = undefined;
    try testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair));
    defer _ = linux.close(pair[0]);
    defer _ = linux.close(pair[1]);
    try testing.expect(!try server.wait(pair[1], false));
    try testing.expectEqual(6, linux.write(pair[0], "stall\n", 6));
    var session: Fixture = .{};
    try server.serveClient(pair[1], &session);
    var unread: [6]u8 = undefined;
    try testing.expectEqual(unread.len, linux.recvfrom(pair[1], &unread, unread.len, linux.MSG.DONTWAIT, null, null));
    try testing.expectEqualStrings("stall\n", &unread);
}
