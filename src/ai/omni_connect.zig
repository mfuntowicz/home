const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;

pub fn run(io: std.Io, path: []const u8) !void {
    const address = try std.Io.net.UnixAddress.init(path);
    const stream = try address.connect(io);
    defer stream.close(io);

    var relay: Relay = .{
        .input = std.Io.File.stdin().handle,
        .output = std.Io.File.stdout().handle,
        .socket = stream.socket.handle,
    };
    try relay.run(-1);
}

// Keep one chunk in flight per direction. A stalled upload must not hide a
// reply or leave a terminal reader waiting for another line after /exit.
const Relay = struct {
    input: linux.fd_t,
    output: linux.fd_t,
    socket: linux.fd_t,
    input_buf: [4096]u8 = undefined,
    reply_buf: [4096]u8 = undefined,
    to_server: []const u8 = &.{},
    to_terminal: []const u8 = &.{},

    fn run(self: *Relay, timeout_ms: i32) !void {
        while (true) {
            var events: i16 = 0;
            if (self.to_terminal.len == 0) events |= linux.POLL.IN;
            if (self.to_server.len != 0) events |= linux.POLL.OUT;
            var fds = [_]linux.pollfd{
                .{ .fd = if (events != 0) self.socket else -1, .events = events, .revents = 0 },
                .{ .fd = if (self.to_server.len == 0) self.input else -1, .events = linux.POLL.IN, .revents = 0 },
                .{ .fd = if (self.to_terminal.len != 0) self.output else -1, .events = linux.POLL.OUT, .revents = 0 },
            };
            const ready = linux.poll(&fds, fds.len, timeout_ms);
            switch (linux.errno(ready)) {
                .SUCCESS => if (ready == 0) return error.WouldBlock,
                .INTR => continue,
                else => return error.PollFailed,
            }

            // HUP may arrive with queued bytes. Only a zero read ends the session.
            if (self.to_terminal.len == 0 and fds[0].revents & (linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL) != 0) {
                self.to_terminal = try readSome(self.socket, &self.reply_buf) orelse continue;
                if (self.to_terminal.len == 0) return;
            }
            if (fds[0].revents != 0 and self.to_server.len != 0) {
                const bytes = self.to_server;
                const n = linux.sendto(self.socket, bytes.ptr, bytes.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
                switch (linux.errno(n)) {
                    .SUCCESS => self.to_server = bytes[n..],
                    .INTR, .AGAIN => {},
                    .PIPE => {
                        self.input = -1;
                        self.to_server = &.{};
                    },
                    else => return error.SendFailed,
                }
            }
            if (fds[2].revents != 0) {
                if (fds[2].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL) != 0) return error.WriteFailed;
                const bytes = self.to_terminal;
                const n = linux.write(self.output, bytes.ptr, bytes.len);
                switch (linux.errno(n)) {
                    .SUCCESS => self.to_terminal = bytes[n..],
                    .INTR, .AGAIN => {},
                    else => return error.WriteFailed,
                }
            }
            if (fds[1].revents != 0) {
                self.to_server = try readSome(self.input, &self.input_buf) orelse continue;
                if (self.to_server.len == 0) {
                    self.input = -1;
                    if (linux.errno(linux.shutdown(self.socket, linux.SHUT.WR)) != .SUCCESS) return error.ShutdownFailed;
                }
            }
        }
    }

    fn readSome(fd: linux.fd_t, buf: []u8) !?[]const u8 {
        const n = linux.read(fd, buf.ptr, buf.len);
        return switch (linux.errno(n)) {
            .SUCCESS => buf[0..n],
            .INTR, .AGAIN => null,
            else => error.ReadFailed,
        };
    }
};

fn testPair() ![2]linux.fd_t {
    var fds: [2]linux.fd_t = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, &fds)));
    return fds;
}

fn expectBytes(fd: linux.fd_t, expected: []const u8) !void {
    var buf: [128]u8 = undefined;
    try testing.expectEqual(expected.len, linux.read(fd, &buf, buf.len));
    try testing.expectEqualStrings(expected, buf[0..expected.len]);
}

test "server EOF drains the last reply and exits with terminal input still open" {
    const terminal = try testPair();
    defer for (terminal) |fd| {
        _ = linux.close(fd);
    };
    const server = try testPair();
    defer for (server) |fd| {
        _ = linux.close(fd);
    };
    var relay: Relay = .{ .input = terminal[0], .output = terminal[0], .socket = server[0] };

    const banner = "Assistant prêt\n> ";
    try testing.expectEqual(banner.len, linux.write(server[1], banner, banner.len));
    try testing.expectError(error.WouldBlock, relay.run(0));
    try expectBytes(terminal[1], banner);

    const command = "/exit\n";
    try testing.expectEqual(command.len, linux.write(terminal[1], command, command.len));
    try testing.expectError(error.WouldBlock, relay.run(0));
    try expectBytes(server[1], command);
    const reply = "Bye\n";
    try testing.expectEqual(reply.len, linux.write(server[1], reply, reply.len));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.shutdown(server[1], linux.SHUT.WR)));
    try relay.run(0);
    try expectBytes(terminal[1], reply);
}

test "stdin EOF delivers all input and half-closes before waiting for a late reply" {
    const terminal = try testPair();
    defer for (terminal) |fd| {
        _ = linux.close(fd);
    };
    const server = try testPair();
    defer for (server) |fd| {
        _ = linux.close(fd);
    };
    var relay: Relay = .{ .input = terminal[0], .output = terminal[0], .socket = server[0] };

    const prompt = "Où est la lumière ?\r\n";
    try testing.expectEqual(prompt.len, linux.write(terminal[1], prompt, prompt.len));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.shutdown(terminal[1], linux.SHUT.WR)));
    try testing.expectError(error.WouldBlock, relay.run(0));
    try expectBytes(server[1], prompt);
    try expectBytes(server[1], "");

    const reply = "Dans l'entrée.\n> ";
    try testing.expectEqual(reply.len, linux.write(server[1], reply, reply.len));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.shutdown(server[1], linux.SHUT.WR)));
    try relay.run(0);
    try expectBytes(terminal[1], reply);
}
