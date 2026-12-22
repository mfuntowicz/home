//! One Linux UDP socket per owner-selected interface and discovery protocol.
//! Sockets, membership and receive buffers never escape the discovery thread.
const std = @import("std");
const linux = std.os.linux;
const h = @import("home");
const backend = @import("backend.zig");
const mdns = @import("mdns.zig");
const ssdp = @import("ssdp.zig");

const Membership = extern struct {
    group: u32,
    address: u32 = 0,
    index: i32,
};

const Socket = struct {
    fd: i32 = -1,
    name: [linux.IFNAMESIZE]u8 = @splat(0),
    len: usize,
    index: u32,

    fn close(self: *Socket) void {
        if (self.fd != -1) _ = linux.close(self.fd);
        self.fd = -1;
    }

    fn option(fd: i32, level: i32, key: u32, value: anytype) h.DriverError!void {
        const bytes = std.mem.asBytes(&value);
        if (linux.errno(linux.setsockopt(fd, level, key, bytes, bytes.len)) != .SUCCESS) return error.Transport;
    }

    fn open(self: *Socket, target: linux.sockaddr.in, ttl: i32) h.DriverError!void {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.Transport;
        const fd: i32 = @intCast(rc);
        errdefer _ = linux.close(fd);
        var ifr = std.mem.zeroes(linux.ifreq);
        ifr.ifrn.name = self.name;
        if (linux.errno(linux.ioctl(fd, linux.SIOCGIFINDEX, @intFromPtr(&ifr))) != .SUCCESS) return error.Offline;
        const index = ifr.ifru.ivalue;
        if (index <= 0 or (self.index != 0 and index != self.index)) return error.InvalidConfig;

        try option(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, @as(i32, 1));
        // Joining alone does not constrain unicast replies or packets from other
        // memberships on a wildcard socket. Never fall back to an unscoped bind.
        try option(fd, linux.SOL.SOCKET, linux.SO.BINDTODEVICE, self.name);
        try option(fd, linux.SOL.IP, linux.IP.MULTICAST_ALL, @as(i32, 0));
        const local = linux.sockaddr.in{ .addr = 0, .port = target.port };
        if (linux.errno(linux.bind(fd, @ptrCast(&local), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.Transport;
        const membership = Membership{ .group = target.addr, .index = index };
        try option(fd, linux.SOL.IP, linux.IP.ADD_MEMBERSHIP, membership);
        try option(fd, linux.SOL.IP, linux.IP.MULTICAST_IF, membership);
        try option(fd, linux.SOL.IP, linux.IP.MULTICAST_TTL, ttl);
        self.fd = fd;
    }
};

pub const SocketBackend = struct {
    const max_interfaces = 16;
    const retry_ms = 30_000;
    const packets_per_interface = 4;

    allocator: std.mem.Allocator,
    kind: backend.BackendKind,
    target: linux.sockaddr.in,
    sockets: [max_interfaces]Socket = undefined,
    configured: usize = 0,
    count: usize = 0,
    retry_at: u64 = 0,
    pending_error: ?h.DriverError = null,

    pub fn init(allocator: std.mem.Allocator, kind: backend.BackendKind) SocketBackend {
        std.debug.assert(kind == .builtin_mdns or kind == .ssdp);
        return .{
            .allocator = allocator,
            .kind = kind,
            .target = .{
                .addr = @bitCast(if (kind == .builtin_mdns) [4]u8{ 224, 0, 0, 251 } else [4]u8{ 239, 255, 255, 250 }),
                .port = std.mem.nativeToBig(u16, if (kind == .builtin_mdns) 5353 else 1900),
            },
        };
    }

    pub fn asBackend(self: *SocketBackend) backend.Backend {
        return .{
            .ptr = self,
            .kind = self.kind,
            .name = if (self.kind == .builtin_mdns) "mdns-udp" else "ssdp-udp",
            .start_fn = startHook,
            .refresh_fn = refreshHook,
            .poll_fn = pollHook,
            .stop_fn = stopHook,
        };
    }

    pub fn deinit(self: *SocketBackend) void {
        for (self.sockets[0..self.configured]) |*socket| socket.close();
        self.configured = 0;
        self.count = 0;
        self.pending_error = null;
        self.retry_at = 0;
    }

    fn stopHook(ptr: *anyopaque) void {
        const self: *SocketBackend = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn openMissing(self: *SocketBackend) void {
        for (self.sockets[0..self.configured]) |*socket| {
            if (socket.fd != -1) continue;
            socket.open(self.target, if (self.kind == .builtin_mdns) 255 else 2) catch |err| {
                self.pending_error = err;
                continue;
            };
            self.count += 1;
        }
    }

    fn startHook(ptr: *anyopaque, request: *const backend.StartRequest) h.DriverError!void {
        const self: *SocketBackend = @ptrCast(@alignCast(ptr));
        self.deinit();
        if (if (self.kind == .builtin_mdns) request.mdns_services.len == 0 else request.ssdp_types.len == 0) return;
        if (request.interfaces.len == 0 or request.interfaces.len > max_interfaces) {
            self.pending_error = error.InvalidConfig;
            return;
        }
        for (request.interfaces) |iface| {
            if (iface.name.len == 0 or iface.name.len >= linux.IFNAMESIZE or std.mem.findScalar(u8, iface.name, 0) != null) {
                self.pending_error = error.InvalidConfig;
                continue;
            }
            for (self.sockets[0..self.configured]) |*socket| {
                if (std.mem.eql(u8, socket.name[0..socket.len], iface.name)) break;
            } else {
                const slot = &self.sockets[self.configured];
                slot.* = .{ .len = iface.name.len, .index = iface.index };
                @memcpy(slot.name[0..slot.len], iface.name);
                self.configured += 1;
            }
        }
        // Start succeeds even when a NIC is down. Poll reports the error once,
        // keeps the other NICs running and retries missing memberships on a timer.
        self.openMissing();
    }

    fn send(self: *SocketBackend, packet: []const u8) h.DriverError!void {
        var failed = false;
        for (self.sockets[0..self.configured]) |*socket| {
            if (socket.fd == -1) continue;
            const rc = linux.sendto(socket.fd, packet.ptr, packet.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, @ptrCast(&self.target), @sizeOf(linux.sockaddr.in));
            if (rc != packet.len) {
                failed = true;
                switch (linux.errno(rc)) {
                    .NODEV, .NETDOWN, .NETUNREACH, .ADDRNOTAVAIL => {
                        socket.close();
                        self.count -= 1;
                    },
                    else => {},
                }
            }
        }
        if (failed) return error.Transport;
    }

    fn refreshHook(ptr: *anyopaque, request: *const backend.RefreshRequest) h.DriverError!void {
        const self: *SocketBackend = @ptrCast(@alignCast(ptr));
        if (self.count == 0) return;
        if (self.kind == .builtin_mdns) {
            if (request.mdns_services.len == 0) return;
            const query = mdns.buildQuery(self.allocator, request.mdns_services) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidConfig;
            defer self.allocator.free(query);
            try self.send(query);
        } else {
            if (request.ssdp_types.len > 64) return error.InvalidConfig;
            for (request.ssdp_types) |target| {
                const query = ssdp.buildSearch(self.allocator, target, 1) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidConfig;
                defer self.allocator.free(query);
                try self.send(query);
            }
        }
    }

    fn pollHook(ptr: *anyopaque, now: u64, sink: backend.BackendEventSink) h.DriverError!void {
        const self: *SocketBackend = @ptrCast(@alignCast(ptr));
        if (self.configured != self.count and self.pending_error == null and now >= self.retry_at) self.openMissing();
        var buf: [9000]u8 = undefined;
        const limit: usize = if (self.kind == .builtin_mdns) buf.len else 8192;
        for (self.sockets[0..self.configured]) |*socket| {
            if (socket.fd == -1) continue;
            for (0..packets_per_interface) |_| {
                const len = linux.recvfrom(socket.fd, &buf, limit, linux.MSG.DONTWAIT | linux.MSG.TRUNC, null, null);
                switch (linux.errno(len)) {
                    .SUCCESS => {},
                    .AGAIN, .INTR => break,
                    else => {
                        socket.close();
                        self.count -= 1;
                        self.pending_error = error.Transport;
                        break;
                    },
                }
                if (len == 0 or len > limit) continue;
                const name = socket.name[0..socket.len];
                try sink.emit(if (self.kind == .builtin_mdns)
                    .{ .mdns_packet = .{ .interface = name, .data = buf[0..len] } }
                else
                    .{ .ssdp_message = .{ .interface = name, .data = buf[0..len] } });
            }
        }
        if (self.pending_error) |err| {
            self.pending_error = null;
            self.retry_at = now +| retry_ms;
            return err;
        }
    }
};
