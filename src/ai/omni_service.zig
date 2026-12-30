//! One resident generator, borrowed by one terminal or stateless Janitor turn at a time.
const std = @import("std");
const linux = std.os.linux;
const chat = @import("omni_chat.zig");
const janitor = @import("omni_janitor.zig");
const testing = std.testing;

pub const socket_path = "/run/homed-assistant/agent.sock";
const janitor_path = "/run/home-janitor.sock";
const Notify = *const fn (c_int, [*:0]const u8) callconv(.c) c_int;
var stop_fd: std.atomic.Value(linux.fd_t) = .init(-1);

/// Resolve activation before loading the model or starting any worker threads.
/// Only systemd binds and unlinks the connector's socket.
pub const Activation = struct {
    systemd: std.DynLib,
    notify: Notify,
    runtime_dir: []const u8,
    janitor_fd: linux.fd_t,

    pub fn init(io: std.Io, env: *const std.process.Environ.Map) !Activation {
        const dir = env.get("RUNTIME_DIRECTORY") orelse return error.MissingRuntimeDirectory;
        if (!std.fs.path.isAbsolute(dir) or env.get("NOTIFY_SOCKET") == null)
            return error.InvalidConfig;
        const stat = try std.Io.Dir.cwd().statFile(io, dir, .{ .follow_symlinks = false });
        if (stat.kind != .directory or stat.permissions.toMode() & 0o027 != 0) return error.UnsafeRuntimeDirectory;

        var systemd = try std.DynLib.open("libsystemd.so.0");
        errdefer systemd.close();
        const notify = systemd.lookup(Notify, "sd_notify") orelse return error.NotificationFailed;
        return .{
            .systemd = systemd,
            .notify = notify,
            .runtime_dir = dir,
            .janitor_fd = try inheritedSocket(&systemd, env),
        };
    }

    pub fn deinit(self: *Activation) void {
        if (self.janitor_fd >= 0) _ = linux.close(self.janitor_fd);
        self.systemd.close();
    }

    fn inheritedSocket(systemd: *std.DynLib, env: *const std.process.Environ.Map) !linux.fd_t {
        const names = env.get("LISTEN_FDNAMES");
        if (names == null and env.get("LISTEN_FDS") == null and env.get("LISTEN_PID") == null) return -1;

        // sd_listen_fds verifies the receiving process and sets close-on-exec.
        const Listen = *const fn (c_int) callconv(.c) c_int;
        const IsUnix = *const fn (c_int, c_int, c_int, [*:0]const u8, usize) callconv(.c) c_int;
        const listen = systemd.lookup(Listen, "sd_listen_fds") orelse return error.InvalidJanitorSocket;
        const is_unix = systemd.lookup(IsUnix, "sd_is_socket_unix") orelse return error.InvalidJanitorSocket;
        if (listen(0) != 1) return error.InvalidJanitorSocket;
        const fd: linux.fd_t = 3; // SD_LISTEN_FDS_START
        errdefer _ = linux.close(fd);
        if (!std.mem.eql(u8, names orelse "", "janitor") or
            is_unix(fd, linux.SOCK.STREAM, 1, janitor_path, 0) <= 0) return error.InvalidJanitorSocket;
        var st: linux.Statx = undefined;
        const mask = linux.STATX{ .TYPE = true, .MODE = true, .UID = true };
        if (linux.errno(linux.statx(linux.AT.FDCWD, janitor_path, linux.AT.SYMLINK_NOFOLLOW, mask, &st)) != .SUCCESS or
            !st.mask.TYPE or !st.mask.MODE or !st.mask.UID or !linux.S.ISSOCK(st.mode) or
            st.uid != 0 or st.mode & 0o7777 != 0o660) return error.InvalidJanitorSocket;

        // An aborted connection between poll and accept must not block the CLI.
        const flags = linux.fcntl(fd, linux.F.GETFL, 0);
        if (linux.errno(flags) != .SUCCESS or
            linux.errno(linux.fcntl(fd, linux.F.SETFL, flags | linux.SOCK.NONBLOCK)) != .SUCCESS)
            return error.InvalidJanitorSocket;
        return fd;
    }
};

fn eventFd() !linux.fd_t {
    const event = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    if (linux.errno(event) != .SUCCESS) return error.WakeFailed;
    return @intCast(event);
}

fn signal(fd: linux.fd_t) void {
    const one: u64 = 1;
    while (linux.errno(linux.write(fd, std.mem.asBytes(&one), @sizeOf(u64))) == .INTR) {}
}

fn stop(_: std.posix.SIG) callconv(.c) void {
    // A shutdown signal can land on any of the generator's threads.
    signal(stop_fd.load(.acquire));
}

/// Called only after a successful, non-retained Hexagon startup turn.
pub fn run(io: std.Io, activation: *const Activation, session: anytype) !void {
    const notify = activation.notify;
    const wake = try eventFd();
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
    const path = try std.fmt.bufPrint(&buf, "{s}/agent.sock", .{activation.runtime_dir});
    const address = try std.Io.net.UnixAddress.init(path);
    var listener = try address.listen(io, .{ .kernel_backlog = 1 });
    defer listener.deinit(io);
    defer std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    if (notify(0, "READY=1\nSTATUS=LFM3-Omni-2B ready on Hexagon (INT8 prefill verified)") <= 0)
        return error.NotificationFailed;
    var server: Server = .{ .io = io, .wake = wake, .notify = notify };
    while (try server.select(listener.socket.handle, activation.janitor_fd, false)) |ready| {
        if (ready == activation.janitor_fd) {
            const rc = linux.accept4(ready, null, null, linux.SOCK.CLOEXEC);
            switch (linux.errno(rc)) {
                .INTR, .AGAIN, .CONNABORTED => continue,
                .SUCCESS => {},
                else => return error.AcceptFailed,
            }
            const fd: linux.fd_t = @intCast(rc);
            defer _ = linux.close(fd);
            var watch: GenerationWatch = .{ .io = io, .fd = fd, .wake = wake };
            session.janitor_watch = &watch;
            defer session.janitor_watch = null;
            server.serveJanitor(fd, session) catch |err| switch (err) {
                // A cancelled in-flight Hexagon operation can quarantine the
                // transport. Never give that generator to the next terminal.
                error.Cancelled => _ = try session.inference.healthCheck(),
                else => return err,
            };
            continue;
        }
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

fn pollUntil(io: std.Io, fds: []linux.pollfd, deadline: std.Io.Timestamp) bool {
    while (true) {
        const left = std.Io.Clock.awake.now(io).durationTo(deadline).nanoseconds;
        if (left <= 0) return false;
        const ms = @divTrunc(left + std.time.ns_per_ms - 1, std.time.ns_per_ms);
        const rc = linux.poll(fds.ptr, fds.len, @intCast(ms));
        switch (linux.errno(rc)) {
            .INTR => continue,
            .SUCCESS => return rc != 0,
            else => return false,
        }
    }
}

/// Only a validated Janitor turn needs a cancellation observer. It never
/// touches the generator or pings the watchdog, and is joined before reuse.
pub const GenerationWatch = struct {
    const CancellationPtr = @typeInfo(@FieldType(@import("ai").CompletionRequest, "cancellation")).optional.child;

    io: std.Io,
    fd: linux.fd_t,
    wake: linux.fd_t,
    cancellation: @typeInfo(CancellationPtr).pointer.child = .{},
    done: linux.fd_t = undefined,
    thread: std.Thread = undefined,

    pub fn start(self: *GenerationWatch) !void {
        self.done = try eventFd();
        errdefer _ = linux.close(self.done);
        const deadline = std.Io.Clock.awake.now(self.io).addDuration(.fromSeconds(100));
        // Keep the default stack: glibc reserves static TLS (including Zig's
        // signal stacks) before observe runs. Its size depends on the linked image.
        self.thread = try std.Thread.spawn(.{}, observe, .{ self, deadline });
    }

    pub fn finish(self: *GenerationWatch) void {
        signal(self.done);
        self.thread.join();
        _ = linux.close(self.done);
    }

    fn observe(self: *GenerationWatch, deadline: std.Io.Timestamp) void {
        var fds = [_]linux.pollfd{
            // HUP/ERR are unconditional. A write half-close alone still
            // permits the caller to receive its answer.
            .{ .fd = self.fd, .events = 0, .revents = 0 },
            .{ .fd = self.wake, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = self.done, .events = linux.POLL.IN, .revents = 0 },
        };
        if (!pollUntil(self.io, &fds, deadline) or fds[0].revents != 0 or fds[1].revents != 0)
            self.cancellation.cancel();
    }
};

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
        return (try self.select(fd, -1, client)) != null;
    }

    fn select(self: *Server, fd: linux.fd_t, janitor_fd: linux.fd_t, client: bool) !?linux.fd_t {
        var fds = [_]linux.pollfd{
            .{ .fd = self.wake, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = janitor_fd, .events = linux.POLL.IN, .revents = 0 },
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
            // Shutdown wins, then the trusted local terminal. A connected
            // terminal owns the generator until it disconnects or idles out.
            if (fds[0].revents != 0) return null;
            if (fds[1].revents != 0) return fd;
            if (fds[2].revents != 0) return janitor_fd;
            idle += 1;
            if (client and idle == 6) return null;
        }
    }

    fn serveClient(self: *Server, fd: linux.fd_t, session: anytype) !void {
        try self.serve(fd, session, .terminal);
    }

    fn serveJanitor(self: *Server, fd: linux.fd_t, session: anytype) !void {
        try self.serve(fd, session, .janitor);
    }

    fn serve(self: *Server, fd: linux.fd_t, session: anytype, comptime protocol: enum { terminal, janitor }) !void {
        defer session.clear();
        var input: [if (protocol == .janitor) 16 * 1024 else chat.max_prompt_bytes + 2]u8 = undefined;
        var output: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &input);
        defer std.crypto.secureZero(u8, &output);
        var peer: Peer = .{
            .server = self,
            .fd = fd,
            .reader = .{ .vtable = &.{ .stream = Peer.read }, .buffer = &input, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = Peer.write }, .buffer = &output },
        };
        if (protocol == .janitor) {
            session.clear();
            peer.read_until = std.Io.Clock.awake.now(self.io).addDuration(.fromSeconds(3));
            janitor.serve(&peer.reader, &peer.writer, session) catch |err| switch (@as(anyerror, err)) {
                // Close this connection without a completion marker. Protocol
                // and peer errors are not faults of the resident generator.
                error.InvalidRequest,
                error.InvalidResponse,
                error.OversizedPrompt,
                error.OversizedResponse,
                error.ReadFailed,
                error.WriteFailed,
                error.EndOfStream,
                error.StreamTooLong,
                error.Busy,
                => return,
                else => return err,
            };
            peer.writer.flush() catch return;
            return;
        }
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
    read_until: ?std.Io.Timestamp = null,
    write_until: ?std.Io.Timestamp = null,

    fn ready(self: *Peer, events: i16, deadline: std.Io.Timestamp) bool {
        var fds = [_]linux.pollfd{
            .{ .fd = self.server.wake, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = self.fd, .events = events, .revents = 0 },
        };
        return pollUntil(self.server.io, &fds, deadline) and fds[0].revents == 0 and
            fds[1].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL) == 0 and
            fds[1].revents & events != 0;
    }

    fn readable(self: *Peer) bool {
        if (self.read_until) |deadline| return self.ready(linux.POLL.IN, deadline);
        return self.server.wait(self.fd, true) catch false;
    }

    fn read(r: *std.Io.Reader, out: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *Peer = @alignCast(@fieldParentPtr("reader", r));
        const dest = limit.slice(try out.writableSliceGreedy(1));
        while (self.readable()) {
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
        var timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };
        if (self.read_until != null) {
            // Partial drains share one absolute budget, not one per chunk.
            const io = self.server.io;
            if (self.write_until == null) self.write_until = std.Io.Clock.awake.now(io).addDuration(.fromSeconds(3));
            const until = self.write_until.?;
            if (!self.ready(linux.POLL.OUT, until)) return error.WriteFailed;
            const remaining = std.Io.Clock.awake.now(io).durationTo(until);
            if (remaining.nanoseconds <= 0) return error.WriteFailed;
            timeout = .{ .duration = .{ .clock = .awake, .raw = remaining } };
        }
        const result = self.server.io.operateTimeout(.{ .net_write = .{
            .socket_handle = self.fd,
            .header = w.buffered(),
            .data = data,
            .splat = splat,
        } }, timeout) catch return error.WriteFailed;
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

const JanitorFixture = struct {
    const head = "{\"model\":\"lfm3-omni\",\"messages\":[";
    const context =
        \\{"role":"system","content":"{\"view\":\"lights\",\"facts\":[{\"target\":\"t0\",\"name\":\"Desk lamp\",\"kind\":\"brightness\",\"unit\":\"percent\",\"value\":30,\"quality\":\"confirmed\",\"writable\":true},{\"target\":\"t1\",\"name\":\"Hall\",\"kind\":\"power\",\"unit\":\"none\",\"value\":false,\"quality\":\"confirmed\",\"writable\":false}]}"}
    ;
    const user = "{\"role\":\"user\",\"content\":\"Où\\nmaintenant ?\"}";
    const tail = "],\"stream\":true}";
    const request = head ++ context ++ "," ++ user ++ tail;
    const message = "<tool_call><function=respond><parameter=message>";
    const end = "</parameter></function></tool_call>";
    const action = "<tool_call><function=propose_action><parameter=target>";
    const value = "</parameter><parameter=value>";
    const proposal = action ++ "t0" ++ value ++ "55" ++ end;
    const answer = "Éclairage : \"Desk lamp\"\nLoad < 250 W. Turn it up. {\"target\":\"t0\",\"value\":55}";

    reply: []const u8 = message ++ answer ++ end,
    calls: usize = 0,
    prompts: usize = 0,
    dirty: bool = false,
    disconnect: bool = false,
    client: linux.fd_t = -1,

    pub fn clear(self: *JanitorFixture) void {
        self.dirty = false;
    }

    pub fn respond(self: *JanitorFixture, _: []const u8, _: *std.Io.Writer) !void {
        self.prompts += 1;
    }

    pub fn respondTools(self: *JanitorFixture, turn: chat.ToolTurn, out: *std.Io.Writer) anyerror!void {
        self.calls += 1;
        try testing.expect(!self.dirty);
        self.dirty = true;
        try testing.expectEqualStrings("", turn.previous_user);
        try testing.expectEqual(0, turn.results.len);
        try testing.expect(turn.system.len != 0 and !std.mem.startsWith(u8, turn.system, "{"));
        try testing.expect(std.mem.find(u8, turn.system, "Desk lamp") != null or std.mem.find(u8, turn.user, "Desk lamp") != null);
        try testing.expect(std.mem.findAny(u8, turn.user, "\r\n") == null);
        try testing.expect(std.mem.find(u8, turn.user, "Où maintenant ?") != null);
        const Tool = struct { name: []const u8 };
        var tools = try std.json.parseFromSlice([2]Tool, testing.allocator, turn.tools_json orelse return error.MissingTools, .{ .ignore_unknown_fields = true });
        defer tools.deinit();
        const a = tools.value[0].name;
        const b = tools.value[1].name;
        try testing.expect((std.mem.eql(u8, a, "respond") and std.mem.eql(u8, b, "propose_action")) or
            (std.mem.eql(u8, b, "respond") and std.mem.eql(u8, a, "propose_action")));
        if (self.disconnect) try testing.expectEqual(0, linux.shutdown(self.client, linux.SHUT.RDWR));
        // A generator write (even a flush) is not a complete native call.
        const split = if (std.mem.findScalar(u8, self.reply, 0xc3)) |i| i + 1 else self.reply.len / 2;
        try out.writeAll(self.reply[0..split]);
        try out.flush();
        try out.writeAll(self.reply[split..]);
    }

    fn exchange(self: *JanitorFixture, input: []const u8, output: []u8) ![]const u8 {
        var pair: [2]linux.fd_t = undefined;
        try testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair));
        self.client = pair[0];
        defer _ = linux.close(pair[0]);
        defer _ = linux.close(pair[1]);
        const split = if (std.mem.findScalar(u8, input, 0xc3)) |i| i + 1 else input.len / 2;
        for ([_][]const u8{ input[0..split], input[split..] }) |part|
            try testing.expectEqual(part.len, linux.write(pair[0], part.ptr, part.len));
        var server: Server = .{ .io = testing.io };
        if (!std.mem.endsWith(u8, input, "\n")) try testing.expectEqual(0, linux.shutdown(pair[0], linux.SHUT.WR));
        try server.serveJanitor(pair[1], self);
        try testing.expectEqual(0, self.prompts);
        try testing.expect(!self.dirty);
        var used: usize = 0;
        while (used < output.len) {
            const n = linux.recvfrom(pair[0], output[used..].ptr, output.len - used, linux.MSG.DONTWAIT, null, null);
            if (linux.errno(n) == .AGAIN or n == 0) return output[0..used];
            try testing.expectEqual(linux.E.SUCCESS, linux.errno(n));
            used += n;
        }
        return error.OversizedStream;
    }

    const Call = struct {
        index: u8,
        id: []const u8,
        type: []const u8,
        function: struct { name: []const u8, arguments: []const u8 },
    };
    const Chunk = struct {
        object: []const u8,
        choices: [1]struct {
            index: u8,
            delta: struct { content: ?[]const u8 = null, tool_calls: ?[1]Call = null },
            finish_reason: ?[]const u8,
        },
    };

    fn expectStream(bytes: []const u8, expected: enum { answer, proposal }) !void {
        const frames = std.mem.cutSuffix(u8, bytes, "\n\ndata: [DONE]\n\n") orelse return error.MissingDone;
        var iter = std.mem.splitSequence(u8, frames, "\n\n");
        var remaining: []const u8 = answer;
        var proposed = false;
        var finished = false;
        while (iter.next()) |frame| {
            try testing.expect(!finished);
            const data = std.mem.cutPrefix(u8, frame, "data: ") orelse return error.InvalidFrame;
            var parsed = try std.json.parseFromSlice(Chunk, testing.allocator, data, .{});
            defer parsed.deinit();
            try testing.expectEqualStrings("chat.completion.chunk", parsed.value.object);
            const choice = parsed.value.choices[0];
            try testing.expectEqual(0, choice.index);
            if (choice.finish_reason) |reason| {
                try testing.expect(choice.delta.content == null and choice.delta.tool_calls == null);
                try testing.expectEqualStrings(if (expected == .answer) "stop" else "tool_calls", reason);
                finished = true;
            } else if (choice.delta.content) |text| {
                try testing.expect(expected == .answer and text.len != 0 and choice.delta.tool_calls == null);
                remaining = std.mem.cutPrefix(u8, remaining, text) orelse return error.UnexpectedContent;
            } else {
                try testing.expect(expected == .proposal and !proposed);
                const calls = choice.delta.tool_calls orelse return error.MissingCall;
                const call = calls[0];
                try testing.expectEqual(0, call.index);
                try testing.expectEqualStrings("call_0", call.id);
                try testing.expectEqualStrings("function", call.type);
                try testing.expectEqualStrings("propose_action", call.function.name);
                const Args = struct { target: []const u8, value: std.json.Value };
                var args = try std.json.parseFromSlice(Args, testing.allocator, call.function.arguments, .{});
                defer args.deinit();
                try testing.expectEqualStrings("t0", args.value.target);
                try testing.expect(args.value.value == .integer and args.value.value.integer == 55);
                proposed = true;
            }
        }
        try testing.expect(finished and (if (expected == .answer) remaining.len == 0 else proposed));
    }
};

test "Janitor normalizes a split multiline question and streams prose separately from one typed proposal" {
    const J = JanitorFixture;
    var session: J = .{};
    var buf: [4096]u8 = undefined;
    try J.expectStream(try session.exchange(J.request ++ "\n", &buf), .answer);
    session.reply = J.proposal;
    try J.expectStream(try session.exchange(J.request ++ "\n", &buf), .proposal);
    try testing.expectEqual(2, session.calls);
}

test "Janitor denies CLI, tools, invalid envelopes and unterminated requests before inference or output" {
    const J = JanitorFixture;
    const prefix = J.head ++ J.context ++ ",";
    const question = prefix ++ "{\"role\":\"user\",\"content\":";
    const padding: [16 * 1024]u8 = @splat(' ');
    const long: [401]u8 = @splat('x');
    var session: J = .{};
    var buf: [4096]u8 = undefined;
    for ([_][]const u8{
        "/help\n",
        "/tools-v1 {\"system\":\"policy\",\"user\":\"Où maintenant ?\",\"previous_user\":\"\",\"tools_json\":null,\"results\":[]}\n",
        J.request,
        padding ++ J.request ++ "\n",
        J.request ++ "{}\n",
        "{\"model\":\"other\",\"messages\":[" ++ J.context ++ "," ++ J.user ++ J.tail ++ "\n",
        prefix ++ J.user ++ "],\"stream\":false}\n",
        prefix ++ J.user ++ "],\"stream\":false,\"stream\":true}\n",
        prefix ++ J.user ++ "],\"stream\":true,\"tools\":[{\"name\":\"inspect\"}]}\n",
        J.head ++ J.user ++ "," ++ J.context ++ J.tail ++ "\n",
        J.head ++ J.user ++ J.tail ++ "\n",
        prefix ++ J.user ++ "," ++ J.user ++ J.tail ++ "\n",
        prefix ++ "{\"role\":\"assistant\",\"content\":\"ok\"}" ++ J.tail ++ "\n",
        question ++ "\"a\",\"content\":\"b\"}" ++ J.tail ++ "\n",
        question ++ "\"a\",\"name\":\"owner\"}" ++ J.tail ++ "\n",
        question ++ "[65]}" ++ J.tail ++ "\n",
        question ++ "\"  \\n \"}" ++ J.tail ++ "\n",
        question ++ "\"  \\u002fclear\"}" ++ J.tail ++ "\n",
        question ++ "\"\\u003ctool_call>\"}" ++ J.tail ++ "\n",
        question ++ "\"x\\u001b\"}" ++ J.tail ++ "\n",
        question ++ "\"bad\xff\"}" ++ J.tail ++ "\n",
        question ++ "\"" ++ long ++ "\"}" ++ J.tail ++ "\n",
    }) |input| {
        try testing.expectEqualStrings("", try session.exchange(input, &buf));
        try testing.expectEqual(0, session.calls);
    }
}

test "Janitor never publishes a partial, ambiguous, ungranted or administrative native call" {
    const J = JanitorFixture;
    const oversized: [8193]u8 = @splat('x');
    var session: J = .{};
    var buf: [16 * 1024]u8 = undefined;
    for ([_][]const u8{
        J.action ++ "t0" ++ J.value ++ "55",
        J.proposal ++ J.proposal,
        "Do this: " ++ J.proposal,
        J.action ++ "t1" ++ J.value ++ "true" ++ J.end,
        J.action ++ "t9" ++ J.value ++ "55" ++ J.end,
        J.action ++ "Desk lamp" ++ J.value ++ "55" ++ J.end,
        J.action ++ "t0" ++ J.value ++ "55" ++ J.value ++ "60" ++ J.end,
        "<tool_call><function=inspect><parameter=target>t0" ++ J.end,
        J.message ++ "Load < 250 W. <tool_call>" ++ J.end,
        J.message ++ "Load < 250 W. <parameter=value>55" ++ J.end,
        J.message ++ J.proposal ++ J.end,
        J.message ++ oversized ++ J.end,
    }, 1..) |reply, n| {
        session.reply = reply;
        try testing.expectEqualStrings("", try session.exchange(J.request ++ "\n", &buf));
        try testing.expectEqual(n, session.calls);
    }
}

test "Janitor drops a disconnected generation and accepts a fresh stateless turn" {
    const J = JanitorFixture;
    var session: J = .{ .disconnect = true, .reply = J.proposal };
    var buf: [4096]u8 = undefined;
    try testing.expectEqualStrings("", try session.exchange(J.request ++ "\n", &buf));
    try testing.expectEqual(1, session.calls);
    session.disconnect = false;
    session.reply = J.message ++ J.answer ++ J.end;
    try J.expectStream(try session.exchange(J.request ++ "\n", &buf), .answer);
    try testing.expectEqual(2, session.calls);
}

test "Janitor generation watch cancels on full disconnect but not on normal completion" {
    const wake = try eventFd();
    defer _ = linux.close(wake);
    var pair: [2]linux.fd_t = undefined;
    try testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair));
    defer _ = linux.close(pair[0]);
    defer _ = linux.close(pair[1]);

    for ([_]bool{ false, true }) |disconnect| {
        var watch: GenerationWatch = .{ .io = testing.io, .fd = pair[1], .wake = wake };
        try watch.start();
        {
            defer watch.finish();
            if (disconnect) try testing.expectEqual(0, linux.shutdown(pair[0], linux.SHUT.RDWR));
        }
        try testing.expectEqual(disconnect, watch.cancellation.isCancelled());
    }
}
