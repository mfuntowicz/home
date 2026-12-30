//! Runtime-facing discovery helpers: deterministic announcement injection for
//! tests/simulation and candidate serialization helpers. Production network
//! backends use the shared discovery codecs; this file performs no network I/O.
const std = @import("std");
const h = @import("home");
const discovery = @import("discovery");

const max_announcement_file_bytes = 64 * 1024;
const max_announcements = 32;

fn readFileAlloc(io: std.Io, allocator: std.mem.Allocator, path: []const u8, limit: usize) ![]u8 {
    var file = if (std.fs.path.isAbsolute(path))
        try std.Io.Dir.openFileAbsolute(io, path, .{})
    else
        try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var buffer: [4096]u8 = undefined;
    var reader = file.reader(io, &buffer);
    return reader.interface.allocRemaining(allocator, .limited(limit)) catch |err| switch (err) {
        error.OutOfMemory, error.StreamTooLong => err,
        error.ReadFailed => error.ReadFailed,
    };
}

pub const SimulatedAnnouncementBackend = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    clock: *const h.Clock,
    last_raw: ?[]u8 = null,
    queue: std.ArrayList(h.Advertisement) = .empty,
    refresh_seen: bool = false,
    started: bool = false,
    parse_errors: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        path: []const u8,
        clock: *const h.Clock,
    ) SimulatedAnnouncementBackend {
        return .{
            .allocator = allocator,
            .io = io,
            .path = path,
            .clock = clock,
        };
    }

    pub fn deinit(self: *SimulatedAnnouncementBackend) void {
        if (self.last_raw) |raw| self.allocator.free(raw);
        self.last_raw = null;
        self.clearQueue();
        self.queue.deinit(self.allocator);
        self.* = undefined;
    }

    fn clearQueue(self: *SimulatedAnnouncementBackend) void {
        for (self.queue.items) |ad| discovery.normalize.freeAdvertisement(self.allocator, ad);
        self.queue.clearRetainingCapacity();
    }

    pub fn asBackend(self: *SimulatedAnnouncementBackend) discovery.Backend {
        return .{
            .ptr = self,
            .kind = .fake,
            .name = "simulated-announcements",
            .start_fn = startHook,
            .refresh_fn = refreshHook,
            .poll_fn = pollHook,
            .stop_fn = stopHook,
        };
    }

    fn startHook(ptr: *anyopaque, request: *const discovery.StartRequest) h.DriverError!void {
        _ = request;
        const self: *SimulatedAnnouncementBackend = @ptrCast(@alignCast(ptr));
        self.started = true;
    }

    fn stopHook(ptr: *anyopaque) void {
        const self: *SimulatedAnnouncementBackend = @ptrCast(@alignCast(ptr));
        self.started = false;
    }

    fn refreshHook(ptr: *anyopaque, request: *const discovery.RefreshRequest) h.DriverError!void {
        _ = request;
        const self: *SimulatedAnnouncementBackend = @ptrCast(@alignCast(ptr));
        self.reload(true) catch {
            self.parse_errors +|= 1;
            return error.InvalidResponse;
        };
        self.refresh_seen = true;
    }

    fn pollHook(ptr: *anyopaque, now_mono_ms: u64, sink: discovery.BackendEventSink) h.DriverError!void {
        _ = now_mono_ms;
        const self: *SimulatedAnnouncementBackend = @ptrCast(@alignCast(ptr));
        if (!self.started) return;
        if (self.refresh_seen) {
            self.reload(false) catch {
                self.parse_errors +|= 1;
            };
        }
        while (self.queue.items.len > 0) {
            const event = self.queue.orderedRemove(0);
            const borrowed = h.Advertisement{ .transport = event.transport, .interface = event.interface, .service_type = event.service_type, .instance_name = event.instance_name, .addresses = event.addresses, .port = event.port, .attributes = event.attributes, .expires_mono_ms = event.expires_mono_ms };
            sink.emit(.{ .advertisement = borrowed }) catch |err| {
                self.queue.insert(self.allocator, 0, event) catch {
                    discovery.normalize.freeAdvertisement(self.allocator, event);
                };
                return err;
            };
            discovery.normalize.freeAdvertisement(self.allocator, event);
        }
    }

    fn reload(self: *SimulatedAnnouncementBackend, force: bool) !void {
        const raw = readFileAlloc(self.io, self.allocator, self.path, max_announcement_file_bytes) catch |err| switch (err) {
            error.FileNotFound => return error.FileNotFound,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        defer self.allocator.free(raw);
        if (!force) {
            if (self.last_raw) |previous| {
                if (std.mem.eql(u8, previous, raw)) return;
            }
        }

        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const parsed = std.json.parseFromSlice(std.json.Value, arena, raw, .{
            .max_value_len = max_announcement_file_bytes,
        }) catch return error.InvalidConfig;

        var items: []const std.json.Value = undefined;
        var default_interface: []const u8 = "eth0";
        switch (parsed.value) {
            .array => |list| items = list.items,
            .object => |object| {
                if (object.get("interface")) |iface_value| {
                    default_interface = switch (iface_value) {
                        .string => |text| if (text.len != 0 and text.len <= 64) text else return error.InvalidConfig,
                        else => return error.InvalidConfig,
                    };
                }
                const announcements_value = object.get("announcements") orelse return error.InvalidConfig;
                items = switch (announcements_value) {
                    .array => |list| list.items,
                    else => return error.InvalidConfig,
                };
            },
            else => return error.InvalidConfig,
        }
        if (items.len > max_announcements) return error.InvalidConfig;

        var fresh_queue: std.ArrayList(h.Advertisement) = .empty;
        errdefer {
            for (fresh_queue.items) |ad| discovery.normalize.freeAdvertisement(self.allocator, ad);
            fresh_queue.deinit(self.allocator);
        }
        for (items) |item| {
            const ad = try self.parseAnnouncement(arena, default_interface, item);
            try fresh_queue.append(self.allocator, ad);
        }

        self.clearQueue();
        self.queue.deinit(self.allocator);
        self.queue = fresh_queue;
        if (self.last_raw) |old| self.allocator.free(old);
        self.last_raw = self.allocator.dupe(u8, raw) catch |err| switch (err) {
            error.OutOfMemory => {
                // Keep the parsed announcements; only the change detector is lost.
                self.last_raw = null;
                return error.OutOfMemory;
            },
        };
    }

    fn parseAnnouncement(
        self: *SimulatedAnnouncementBackend,
        arena: std.mem.Allocator,
        default_interface: []const u8,
        raw: std.json.Value,
    ) !h.Advertisement {
        const object = switch (raw) {
            .object => |map| map,
            else => return error.InvalidConfig,
        };
        const transport_text = if (object.get("transport")) |value| switch (value) {
            .string => |text| text,
            else => return error.InvalidConfig,
        } else "mdns";
        const transport: h.TransportKind = if (std.mem.eql(u8, transport_text, "mdns"))
            .mdns
        else if (std.mem.eql(u8, transport_text, "ssdp"))
            .ssdp
        else if (std.mem.eql(u8, transport_text, "vendor"))
            .vendor
        else if (std.mem.eql(u8, transport_text, "ble"))
            .ble
        else
            return error.InvalidConfig;

        const interface = if (object.get("interface")) |value| switch (value) {
            .string => |text| if (text.len != 0) text else return error.InvalidConfig,
            else => return error.InvalidConfig,
        } else default_interface;

        const service_type = try requiredString(object, "service_type");
        const instance_name = try requiredString(object, "instance_name");
        const addresses_value = object.get("addresses") orelse return error.InvalidConfig;
        const address_items = switch (addresses_value) {
            .array => |list| list.items,
            else => return error.InvalidConfig,
        };
        if (address_items.len == 0 or address_items.len > 8) return error.InvalidConfig;
        var addresses: std.ArrayList([]const u8) = .empty;
        for (address_items) |item| {
            const address = switch (item) {
                .string => |text| if (text.len != 0) text else return error.InvalidConfig,
                else => return error.InvalidConfig,
            };
            try addresses.append(arena, address);
        }

        var port: ?u16 = null;
        if (object.get("port")) |value| {
            const number = switch (value) {
                .integer => |integer| integer,
                else => return error.InvalidConfig,
            };
            if (number < 1 or number > 65535) return error.InvalidConfig;
            port = @intCast(number);
        }

        var ttl_ms: u64 = 120_000;
        if (object.get("ttl_ms")) |value| {
            const number = switch (value) {
                .integer => |integer| integer,
                else => return error.InvalidConfig,
            };
            if (number <= 0) return error.InvalidConfig;
            ttl_ms = @intCast(number);
        }

        var attributes: []const u8 = "";
        if (object.get("attributes")) |value| {
            switch (value) {
                .string => |text| attributes = text,
                .object => |map| {
                    var buffer: std.ArrayList(u8) = .empty;
                    var iterator = map.iterator();
                    var first = true;
                    while (iterator.next()) |entry| {
                        const attr_value = switch (entry.value_ptr.*) {
                            .string => |text| text,
                            else => return error.InvalidConfig,
                        };
                        if (!first) try buffer.append(arena, ';');
                        first = false;
                        try buffer.appendSlice(arena, entry.key_ptr.*);
                        try buffer.append(arena, '=');
                        try buffer.appendSlice(arena, attr_value);
                    }
                    attributes = buffer.items;
                },
                else => return error.InvalidConfig,
            }
        }

        const raw_ad = h.Advertisement{
            .transport = transport,
            .interface = interface,
            .service_type = service_type,
            .instance_name = instance_name,
            .addresses = addresses.items,
            .port = port,
            .attributes = attributes,
            .expires_mono_ms = self.clock.mono_ms +| ttl_ms,
        };
        return discovery.normalize.cloneAdvertisement(self.allocator, raw_ad);
    }
};

fn requiredString(object: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const value = object.get(name) orelse return error.InvalidConfig;
    return switch (value) {
        .string => |text| if (text.len != 0) text else error.InvalidConfig,
        else => error.InvalidConfig,
    };
}

pub fn candidateId(allocator: std.mem.Allocator, view: *const discovery.CandidateView) ![]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("home.candidate.v1");
    hasher.update(&[_]u8{0});
    hasher.update(view.key);
    // A provisional vendor slot can change address between display and Add.
    // Invalidate that choice without promoting a locator to a device ID.
    if (!view.stable_key and view.advertisement.transport == .vendor) {
        for (view.advertisement.addresses) |address| {
            hasher.update(&.{0});
            hasher.update(address);
        }
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    const hex = std.fmt.bytesToHex(digest[0..16], .lower);
    return std.fmt.allocPrint(allocator, "cand-{s}", .{hex});
}

pub fn writeAttributesJson(writer: *std.Io.Writer, allocator: std.mem.Allocator, attributes: []const u8) !void {
    writer.writeByte('{') catch return error.OutOfMemory;
    if (attributes.len != 0 and attributes[0] == '{') {
        // Already a JSON object; emit its textual form when it parses to an
        // object of string values, otherwise fall back to empty attributes.
        var parsed = std.json.parseFromSlice(std.json.Value, allocator, attributes, .{}) catch {
            writer.writeByte('}') catch return error.OutOfMemory;
            return;
        };
        defer parsed.deinit();
        if (parsed.value == .object) {
            var first = true;
            var iterator = parsed.value.object.iterator();
            while (iterator.next()) |entry| {
                const text = switch (entry.value_ptr.*) {
                    .string => |value| value,
                    else => continue,
                };
                if (!first) writer.writeByte(',') catch return error.OutOfMemory;
                first = false;
                try writeJsonString(writer, entry.key_ptr.*);
                writer.writeByte(':') catch return error.OutOfMemory;
                try writeJsonString(writer, text);
            }
        }
        writer.writeByte('}') catch return error.OutOfMemory;
        return;
    }
    var first = true;
    var index: usize = 0;
    while (index < attributes.len) {
        while (index < attributes.len and isAttributeDelimiter(attributes[index])) index += 1;
        if (index >= attributes.len) break;
        const start = index;
        while (index < attributes.len and !isAttributeDelimiter(attributes[index])) index += 1;
        const token = attributes[start..index];
        const eq = std.mem.indexOfScalar(u8, token, '=') orelse continue;
        const key = token[0..eq];
        const value = token[eq + 1 ..];
        if (key.len == 0) continue;
        if (!first) writer.writeByte(',') catch return error.OutOfMemory;
        first = false;
        try writeJsonString(writer, key);
        writer.writeByte(':') catch return error.OutOfMemory;
        try writeJsonString(writer, value);
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn isAttributeDelimiter(char: u8) bool {
    return char == ';' or char == '\n' or char == '\r' or char == '&' or char == 0;
}

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    std.json.Stringify.encodeJsonString(text, .{}, writer) catch return error.OutOfMemory;
}

pub fn transportName(transport: h.TransportKind) []const u8 {
    return switch (transport) {
        .mdns => "mdns",
        .ssdp => "ssdp",
        .ble => "ble",
        .vendor => "vendor",
        .manual => "manual",
    };
}
