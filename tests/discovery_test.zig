const std = @import("std");
const h = @import("home");
const d = @import("discovery");
const fixture_registry = @import("fixture_registry");

const DnsBuilder = struct {
    allocator: std.mem.Allocator,
    bytes: std.ArrayList(u8) = .empty,
    qd: u16 = 0,
    an: u16 = 0,

    fn init(allocator: std.mem.Allocator) !DnsBuilder {
        var builder = DnsBuilder{ .allocator = allocator };
        const header: [12]u8 = @splat(0);
        try builder.bytes.appendSlice(allocator, &header);
        return builder;
    }

    fn deinit(self: *DnsBuilder) void {
        self.bytes.deinit(self.allocator);
    }

    fn appendU16(self: *DnsBuilder, value: u16) !void {
        var buffer: [2]u8 = undefined;
        std.mem.writeInt(u16, &buffer, value, .big);
        try self.bytes.appendSlice(self.allocator, &buffer);
    }

    fn appendU32(self: *DnsBuilder, value: u32) !void {
        var buffer: [4]u8 = undefined;
        std.mem.writeInt(u32, &buffer, value, .big);
        try self.bytes.appendSlice(self.allocator, &buffer);
    }

    fn appendEncodedName(self: *DnsBuilder, list: *std.ArrayList(u8), value: []const u8) !void {
        var position: usize = 0;
        while (position < value.len) {
            if (value[position] == '.') {
                position += 1;
                continue;
            }
            const dot = std.mem.findScalarPos(u8, value, position, '.') orelse value.len;
            const label = value[position..dot];
            try list.append(self.allocator, @intCast(label.len));
            try list.appendSlice(self.allocator, label);
            position = dot;
        }
        try list.append(self.allocator, 0);
    }

    fn name(self: *DnsBuilder, value: []const u8) !void {
        try self.appendEncodedName(&self.bytes, value);
    }

    fn question(self: *DnsBuilder, qname: []const u8) !void {
        try self.name(qname);
        try self.appendU16(12);
        try self.appendU16(1);
        self.qd += 1;
    }

    fn addRecord(self: *DnsBuilder, owner: []const u8, rtype: u16, ttl: u32, rdata: []const u8) !void {
        try self.name(owner);
        try self.appendU16(rtype);
        try self.appendU16(1);
        try self.appendU32(ttl);
        try self.appendU16(@intCast(rdata.len));
        try self.bytes.appendSlice(self.allocator, rdata);
        self.an += 1;
    }

    fn addPtr(self: *DnsBuilder, owner: []const u8, target: []const u8, ttl: u32) !void {
        var rdata: std.ArrayList(u8) = .empty;
        defer rdata.deinit(self.allocator);
        try self.appendEncodedName(&rdata, target);
        try self.addRecord(owner, 12, ttl, rdata.items);
    }

    fn addSrv(self: *DnsBuilder, owner: []const u8, port: u16, target: []const u8, ttl: u32) !void {
        var rdata: std.ArrayList(u8) = .empty;
        defer rdata.deinit(self.allocator);
        try rdata.appendSlice(self.allocator, &[_]u8{ 0, 0, 0, 0 });
        var port_bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &port_bytes, port, .big);
        try rdata.appendSlice(self.allocator, &port_bytes);
        try self.appendEncodedName(&rdata, target);
        try self.addRecord(owner, 33, ttl, rdata.items);
    }

    fn addTxt(self: *DnsBuilder, owner: []const u8, entries: []const []const u8, ttl: u32) !void {
        var rdata: std.ArrayList(u8) = .empty;
        defer rdata.deinit(self.allocator);
        for (entries) |entry| {
            try rdata.append(self.allocator, @intCast(entry.len));
            try rdata.appendSlice(self.allocator, entry);
        }
        try self.addRecord(owner, 16, ttl, rdata.items);
    }

    fn addA(self: *DnsBuilder, owner: []const u8, ip: [4]u8, ttl: u32) !void {
        try self.addRecord(owner, 1, ttl, &ip);
    }

    fn addAaaa(self: *DnsBuilder, owner: []const u8, ip: [16]u8, ttl: u32) !void {
        try self.addRecord(owner, 28, ttl, &ip);
    }

    fn finish(self: *DnsBuilder) ![]u8 {
        std.mem.writeInt(u16, self.bytes.items[2..4], 0x8400, .big);
        std.mem.writeInt(u16, self.bytes.items[4..6], self.qd, .big);
        std.mem.writeInt(u16, self.bytes.items[6..8], self.an, .big);
        return self.bytes.toOwnedSlice(self.allocator);
    }
};

fn buildMdnsFixture(allocator: std.mem.Allocator, ttl: u32) ![]u8 {
    var builder = try DnsBuilder.init(allocator);
    defer builder.deinit();
    try builder.addPtr("_hue._tcp.local.", "Living Room._hue._tcp.local.", ttl);
    try builder.addSrv("Living Room._hue._tcp.local.", 443, "bridge.local.", ttl);
    try builder.addTxt("Living Room._hue._tcp.local.", &.{ "id=abc123", "model=Hue Bridge", "flag" }, ttl);
    try builder.addA("bridge.local.", .{ 192, 168, 1, 10 }, ttl);
    try builder.addAaaa("bridge.local.", .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, ttl);
    return builder.finish();
}

fn buildPtrOnly(allocator: std.mem.Allocator, instance: []const u8, ttl: u32) ![]u8 {
    var builder = try DnsBuilder.init(allocator);
    defer builder.deinit();
    var target_buffer: [256]u8 = undefined;
    const target = try std.fmt.bufPrint(&target_buffer, "{s}._hue._tcp.local.", .{instance});
    try builder.addPtr("_hue._tcp.local.", target, ttl);
    return builder.finish();
}

const EventTally = struct {
    counts: [@typeInfo(d.EventKind).@"enum".field_names.len]usize = @splat(0),

    fn callback(ptr: ?*anyopaque, event: d.Event) void {
        const self: *EventTally = @ptrCast(@alignCast(ptr.?));
        self.counts[@backingInt(event.kind)] += 1;
    }

    fn callbackValue(self: *EventTally) d.EventCallback {
        return .{ .ctx = self, .call = callback };
    }

    fn count(self: *const EventTally, kind: d.EventKind) usize {
        return self.counts[@backingInt(kind)];
    }
};

const IdentifyFixture = struct {
    external_id: ?[]const u8 = null,
    model: ?[]const u8 = null,
    calls: usize = 0,
};

fn identifyHook(ptr: ?*anyopaque, driver_index: usize, ad: h.Advertisement) ?h.Hint {
    _ = driver_index;
    _ = ad;
    const state: *IdentifyFixture = @ptrCast(@alignCast(ptr.?));
    state.calls += 1;
    if (state.external_id == null and state.model == null) return null;
    return .{ .external_id = state.external_id, .model = state.model };
}

fn identifyViaFixture(_: ?*anyopaque, driver_index: usize, ad: h.Advertisement) ?h.Hint {
    return fixture_registry.identify(driver_index, ad);
}

const TransportProbe = struct {
    calls: usize = 0,
    last_key: []const u8 = "",

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *TransportProbe = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.last_key = request.key;
        response.* = .{ .status = 200, .body = "ok" };
    }

    fn handle(self: *TransportProbe) h.Transport {
        return .{ .ptr = self, .send_fn = send };
    }
};

const VendorHookFixture = struct {
    calls: usize = 0,
    last_driver_index: usize = 0,
    interfaces_len: usize = 0,
    interface_name: []const u8 = "",
    deadline_mono_ms: u64 = 0,
    max_candidates: usize = 0,
    max_metadata_bytes: usize = 0,
    transport_calls: usize = 0,

    fn discover(ptr: ?*anyopaque, driver_index: usize, discovery: *h.DiscoveryContext) h.DriverError!void {
        const self: *VendorHookFixture = @ptrCast(@alignCast(ptr.?));
        self.calls += 1;
        self.last_driver_index = driver_index;
        self.interfaces_len = discovery.interfaces.len;
        if (discovery.interfaces.len != 0) self.interface_name = discovery.interfaces[0].name;
        self.deadline_mono_ms = discovery.deadline_mono_ms;
        self.max_candidates = discovery.limits.max_candidates;
        self.max_metadata_bytes = discovery.limits.max_metadata_bytes;
        try discovery.cancellation.check();
        var response: h.TransportResponse = undefined;
        try discovery.transport.send(.{ .key = "vendor-probe" }, &response);
        self.transport_calls += 1;
        const addresses = [_][]const u8{"192.168.1.55"};
        try discovery.sink.candidate(.{
            .transport = .vendor,
            .interface = if (discovery.interfaces.len != 0) discovery.interfaces[0].name else "",
            .service_type = "sample-vendor",
            .instance_name = "vendor-1",
            .addresses = &addresses,
            .port = 9000,
            .attributes = "vendor=ok",
        });
    }
};

fn probeFn(ptr: ?*anyopaque) bool {
    const value: *bool = @ptrCast(@alignCast(ptr.?));
    return value.*;
}

fn mdnsAd(
    addresses: []const []const u8,
    instance: []const u8,
    port: u16,
    attributes: []const u8,
    expires_mono_ms: u64,
) h.Advertisement {
    return .{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_hue._tcp.local.",
        .instance_name = instance,
        .addresses = addresses,
        .port = port,
        .attributes = attributes,
        .expires_mono_ms = expires_mono_ms,
    };
}

test "normalization of DNS names, IPv6 scopes and service types" {
    const allocator = std.testing.allocator;
    const service = try d.normalize.normalizeServiceType(allocator, "_Hue._TCP.LOCAL");
    defer allocator.free(service);
    try std.testing.expectEqualStrings("_hue._tcp.local.", service);
    try std.testing.expectError(error.InvalidName, d.normalize.normalizeServiceType(allocator, "bad service.local."));
    try std.testing.expectError(error.InvalidName, d.normalize.normalizeServiceType(allocator, "_hue..tcp.local."));

    const instance = try d.normalize.normalizeDnsName(allocator, "Living Room");
    defer allocator.free(instance);
    try std.testing.expectEqualStrings("living room.", instance);

    const v6_scoped = try d.normalize.normalizeAddress(allocator, "FE80:0:0:0:0:0:0:1%eth0", "wlan0");
    defer allocator.free(v6_scoped);
    try std.testing.expectEqualStrings("fe80::1%eth0", v6_scoped);

    const v6_inherited = try d.normalize.normalizeAddress(allocator, "fe80::1", "eth0");
    defer allocator.free(v6_inherited);
    try std.testing.expectEqualStrings("fe80::1%eth0", v6_inherited);

    const v6_index = try d.normalize.normalizeAddress(allocator, "2001:DB8:0:0::1", null);
    defer allocator.free(v6_index);
    try std.testing.expectEqualStrings("2001:db8::1", v6_index);

    const v4 = try d.normalize.normalizeAddress(allocator, "192.168.1.20", null);
    defer allocator.free(v4);
    try std.testing.expectEqualStrings("192.168.1.20", v4);

    try std.testing.expectError(error.InvalidAddress, d.normalize.normalizeAddress(allocator, "192.168.001.2", null));
    try std.testing.expectError(error.InvalidScope, d.normalize.normalizeAddress(allocator, "fe80::1%", null));

    try std.testing.expectError(error.FileUrlBlocked, d.normalize.parseHttpLocation("file:///etc/passwd"));
}

test "mDNS codec parses DNS-SD records, compression and goodbyes" {
    const allocator = std.testing.allocator;
    const packet = try buildMdnsFixture(allocator, 120);
    defer allocator.free(packet);
    var parsed = try d.mdns.parseResponse(allocator, packet, .{});
    defer parsed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), parsed.services.len);
    const service = parsed.services[0];
    try std.testing.expectEqualStrings("_hue._tcp.local.", service.service_type);
    try std.testing.expectEqualStrings("Living Room", service.instance_name);
    try std.testing.expectEqualStrings("bridge.local.", service.host);
    try std.testing.expectEqual(@as(usize, 2), service.addresses.len);
    try std.testing.expectEqualStrings("192.168.1.10", service.addresses[0]);
    try std.testing.expectEqualStrings("fe80::1", service.addresses[1]);
    try std.testing.expectEqual(@as(?u16, 443), service.port);
    try std.testing.expectEqualStrings("id=abc123\nmodel=Hue Bridge\nflag", service.attributes);
    try std.testing.expectEqual(@as(u64, 120_000), service.ttl_ms);
    try std.testing.expect(!service.goodbye);

    // TTL 0 is a goodbye record.
    const goodbye_packet = try buildPtrOnly(allocator, "Living Room", 0);
    defer allocator.free(goodbye_packet);
    var goodbye = try d.mdns.parseResponse(allocator, goodbye_packet, .{});
    defer goodbye.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), goodbye.services.len);
    try std.testing.expect(goodbye.services[0].goodbye);
    try std.testing.expectEqual(@as(u64, 0), goodbye.services[0].ttl_ms);

    // Compression pointer in PTR RDATA references an earlier question name.
    var compressed = try DnsBuilder.init(allocator);
    defer compressed.deinit();
    try compressed.question("Inst._x._tcp.local.");
    try compressed.addRecord("_x._tcp.local.", 12, 60, &[_]u8{ 0xc0, 0x0c });
    const compressed_packet = try compressed.finish();
    defer allocator.free(compressed_packet);
    var compressed_parsed = try d.mdns.parseResponse(allocator, compressed_packet, .{});
    defer compressed_parsed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), compressed_parsed.services.len);
    try std.testing.expectEqualStrings("Inst", compressed_parsed.services[0].instance_name);
    try std.testing.expectEqualStrings("_x._tcp.local.", compressed_parsed.services[0].service_type);
    try std.testing.expectEqual(@as(u64, 60_000), compressed_parsed.services[0].ttl_ms);

    const query = try d.mdns.buildQuery(allocator, &.{ "_hue._tcp.local.", "_sample._tcp.local." });
    defer allocator.free(query);
    try std.testing.expectEqual(@as(u16, 2), std.mem.readInt(u16, query[4..6], .big));
    try std.testing.expect(std.mem.find(u8, query, "_hue") != null);
    try std.testing.expect(std.mem.find(u8, query, "_sample") != null);
}

test "mDNS codec rejects malformed packets with bounded depth" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.Truncated, d.mdns.parseResponse(allocator, &[_]u8{ 0, 0, 1 }, .{}));

    const huge = try allocator.alloc(u8, 9001);
    defer allocator.free(huge);
    @memset(huge, 0);
    try std.testing.expectError(error.PacketTooLarge, d.mdns.parseResponse(allocator, huge, .{}));

    var too_many: [12]u8 = @splat(0);
    std.mem.writeInt(u16, too_many[2..4], 0x8400, .big);
    std.mem.writeInt(u16, too_many[6..8], 129, .big);
    try std.testing.expectError(error.TooManyRecords, d.mdns.parseResponse(allocator, &too_many, .{}));

    // Owner label overruns the packet.
    var overrun: [14]u8 = @splat(0);
    std.mem.writeInt(u16, overrun[2..4], 0x8400, .big);
    std.mem.writeInt(u16, overrun[6..8], 1, .big);
    overrun[12] = 5;
    overrun[13] = 'a';
    try std.testing.expectError(error.Truncated, d.mdns.parseResponse(allocator, &overrun, .{}));

    // Self-referential and out-of-range compression pointers fail closed.
    var self_pointer: [16]u8 = @splat(0);
    std.mem.writeInt(u16, self_pointer[2..4], 0x8400, .big);
    std.mem.writeInt(u16, self_pointer[6..8], 1, .big);
    self_pointer[12] = 0xc0;
    self_pointer[13] = 0x0c;
    try std.testing.expectError(error.BadPointer, d.mdns.parseResponse(allocator, &self_pointer, .{}));

    var far_pointer = self_pointer;
    far_pointer[13] = 0xff;
    try std.testing.expectError(error.BadPointer, d.mdns.parseResponse(allocator, &far_pointer, .{}));

    // 20-deep backward compression chain exceeds max_depth = 16.
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(allocator);
    const header: [12]u8 = @splat(0);
    try deep.appendSlice(allocator, &header);
    std.mem.writeInt(u16, deep.items[2..4], 0x8400, .big);
    std.mem.writeInt(u16, deep.items[6..8], 2, .big);
    const base_name_offset = deep.items.len;
    try deep.appendSlice(allocator, &[_]u8{ 0x04, 'i', 'n', 's', 't', 0 });
    // Unknown record (type 99) carrying 20 chained pointers in RDATA.
    var type_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &type_buf, 99, .big);
    try deep.appendSlice(allocator, &type_buf);
    std.mem.writeInt(u16, &type_buf, 1, .big);
    try deep.appendSlice(allocator, &type_buf);
    try deep.appendSlice(allocator, &[_]u8{ 0, 0, 0, 60 });
    const rdlen: u16 = 40;
    std.mem.writeInt(u16, &type_buf, rdlen, .big);
    try deep.appendSlice(allocator, &type_buf);
    const rdata_start = deep.items.len;
    var chain_index: usize = 0;
    var last_q_offset: usize = 0;
    while (chain_index < 20) : (chain_index += 1) {
        const current_offset = deep.items.len;
        const target = if (chain_index == 0) base_name_offset else last_q_offset;
        try deep.append(allocator, @intCast(0xc0 | (target >> 8)));
        try deep.append(allocator, @intCast(target & 0xff));
        last_q_offset = current_offset;
    }
    // Record 2 owner pointer jumps to the last chain pointer.
    const owner2_offset = deep.items.len;
    try deep.append(allocator, @intCast(0xc0 | (last_q_offset >> 8)));
    try deep.append(allocator, @intCast(last_q_offset & 0xff));
    _ = owner2_offset;
    _ = rdata_start;
    try std.testing.expectError(error.CompressionDepthExceeded, d.mdns.parseResponse(allocator, deep.items, .{}));

    // Bad TXT length byte.
    var bad_txt = try DnsBuilder.init(allocator);
    defer bad_txt.deinit();
    try bad_txt.addRecord("Inst._hue._tcp.local.", 16, 60, &[_]u8{ 5, 'a' });
    const bad_txt_packet = try bad_txt.finish();
    defer allocator.free(bad_txt_packet);
    try std.testing.expectError(error.InvalidTxt, d.mdns.parseResponse(allocator, bad_txt_packet, .{}));

    // Wrong RDATA lengths for A and SRV records.
    var bad_a = try DnsBuilder.init(allocator);
    defer bad_a.deinit();
    try bad_a.addRecord("host.local.", 1, 60, &[_]u8{ 1, 2, 3 });
    const bad_a_packet = try bad_a.finish();
    defer allocator.free(bad_a_packet);
    try std.testing.expectError(error.InvalidRecordData, d.mdns.parseResponse(allocator, bad_a_packet, .{}));

    var bad_srv = try DnsBuilder.init(allocator);
    defer bad_srv.deinit();
    try bad_srv.addRecord("Inst._hue._tcp.local.", 33, 60, &[_]u8{ 0, 0, 0 });
    const bad_srv_packet = try bad_srv.finish();
    defer allocator.free(bad_srv_packet);
    try std.testing.expectError(error.InvalidRecordData, d.mdns.parseResponse(allocator, bad_srv_packet, .{}));

    // Query flags (QR=0) are rejected by the response parser.
    var query_flags: [12]u8 = @splat(0);
    std.mem.writeInt(u16, query_flags[2..4], 0x0000, .big);
    try std.testing.expectError(error.InvalidPacket, d.mdns.parseResponse(allocator, &query_flags, .{}));
}

test "SSDP codec parses M-SEARCH and responses and rejects malformed input" {
    const allocator = std.testing.allocator;
    const built = try d.ssdp.buildSearch(allocator, "urn:schemas-upnp-org:device:Basic:1", 1);
    defer allocator.free(built);
    const request = try d.ssdp.parseMessage(built, .{});
    try std.testing.expect(request == .request);
    try std.testing.expectEqualStrings("urn:schemas-upnp-org:device:Basic:1", request.request.st);
    try std.testing.expectEqual(@as(u16, 1), request.request.mx);
    try std.testing.expectError(error.InvalidMx, d.ssdp.buildSearch(allocator, "urn:x", 0));
    try std.testing.expectError(error.InvalidServiceType, d.ssdp.buildSearch(allocator, "bad type", 1));

    const response_text =
        "HTTP/1.1 200 OK\r\n" ++
        "CACHE-CONTROL: max-age=120\r\n" ++
        "LOCATION: http://192.168.1.20:80/desc.xml\r\n" ++
        "USN: uuid:fixture-bridge\r\n" ++
        "ST: urn:schemas-upnp-org:device:Basic:1\r\n\r\n";
    const response = try d.ssdp.parseMessage(response_text, .{});
    try std.testing.expect(response == .response);
    try std.testing.expectEqual(@as(u16, 200), response.response.status);
    try std.testing.expectEqualStrings("uuid:fixture-bridge", response.response.usn);
    try std.testing.expectEqual(@as(?u64, 120), response.response.max_age_s);
    try std.testing.expectEqualStrings("192.168.1.20", response.response.location.host);
    try std.testing.expectEqual(@as(?u16, 80), response.response.location.port);

    const file_location =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: file:///etc/passwd\r\n" ++
        "USN: uuid:x\r\nST: test\r\n\r\n";
    try std.testing.expectError(error.FileUrlBlocked, d.ssdp.parseMessage(file_location, .{}));

    const ftp_location =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: ftp://192.168.1.20/x\r\n" ++
        "USN: uuid:x\r\nST: test\r\n\r\n";
    try std.testing.expectError(error.UnsupportedScheme, d.ssdp.parseMessage(ftp_location, .{}));

    const duplicate_location =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: http://192.168.1.20/x\r\n" ++
        "LOCATION: http://192.168.1.21/x\r\n" ++
        "USN: uuid:x\r\nST: test\r\n\r\n";
    try std.testing.expectError(error.DuplicateHeader, d.ssdp.parseMessage(duplicate_location, .{}));

    const folded =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: http://192.168.1.20/x\r\n" ++
        " continued\r\n" ++
        "USN: uuid:x\r\nST: test\r\n\r\n";
    try std.testing.expectError(error.InvalidHeader, d.ssdp.parseMessage(folded, .{}));

    const lf_only =
        "HTTP/1.1 200 OK\n" ++
        "LOCATION: http://192.168.1.20/x\n" ++
        "USN: uuid:x\nST: test\n\n";
    try std.testing.expectError(error.Truncated, d.ssdp.parseMessage(lf_only, .{}));

    const bad_request =
        "M-SEARCH * HTTP/1.1\r\n" ++
        "HOST: 239.255.255.250:1900\r\n" ++
        "MAN: \"ssdp:discover\"\r\n" ++
        "MX: 0\r\n" ++
        "ST: test\r\n\r\n";
    try std.testing.expectError(error.InvalidMx, d.ssdp.parseMessage(bad_request, .{}));

    const missing_man =
        "M-SEARCH * HTTP/1.1\r\n" ++
        "HOST: 239.255.255.250:1900\r\n" ++
        "MX: 1\r\n" ++
        "ST: test\r\n\r\n";
    try std.testing.expectError(error.MissingHeader, d.ssdp.parseMessage(missing_man, .{}));

    try std.testing.expectError(error.Truncated, d.ssdp.parseMessage("", .{}));
    const huge = try allocator.alloc(u8, 8193);
    defer allocator.free(huge);
    @memset(huge, 'A');
    try std.testing.expectError(error.TooLarge, d.ssdp.parseMessage(huge, .{}));

    var many_headers: std.ArrayList(u8) = .empty;
    defer many_headers.deinit(allocator);
    try many_headers.appendSlice(allocator, "HTTP/1.1 200 OK\r\n");
    var header_index: usize = 0;
    while (header_index < 65) : (header_index += 1) {
        try many_headers.appendSlice(allocator, "X-Test: value\r\n");
    }
    try many_headers.appendSlice(allocator, "\r\n");
    try std.testing.expectError(error.TooManyHeaders, d.ssdp.parseMessage(many_headers.items, .{}));
}

fn baseLanPolicy(interfaces: []const h.Interface, ports: []const d.PortRange, protocols: []const d.Protocol) d.Policy {
    return .{
        .allowed_interfaces = interfaces,
        .allowed_ports = ports,
        .allowed_protocols = protocols,
    };
}

test "destination validation blocks unsafe targets and enforces interface/port policy" {
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const ports = [_]d.PortRange{ d.PortRange.single(443), d.PortRange.single(80) };
    const protocols = [_]d.Protocol{ .https, .http };
    const policy = baseLanPolicy(&interfaces, &ports, &protocols);

    const good = d.Destination{ .protocol = .https, .interface = "eth0", .address = "192.168.1.10", .port = 443 };
    try d.validate.validateDestination(good, policy);

    try std.testing.expectError(error.LoopbackBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "127.0.0.1", .port = 443 }, policy));
    try std.testing.expectError(error.LoopbackBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "::1", .port = 443 }, policy));
    try std.testing.expectError(error.MetadataEndpointBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "169.254.169.254", .port = 443 }, policy));
    try std.testing.expectError(error.MetadataEndpointBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "fe80::a9fe:a9fe", .port = 443 }, policy));
    try std.testing.expectError(error.LinkLocalBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "169.254.1.2", .port = 443 }, policy));
    try std.testing.expectError(error.LinkLocalBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "fe80::1", .port = 443 }, policy));
    try std.testing.expectError(error.UnspecifiedBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "0.0.0.0", .port = 443 }, policy));
    try std.testing.expectError(error.BroadcastBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "255.255.255.255", .port = 443 }, policy));
    try std.testing.expectError(error.MulticastControlBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "224.0.0.251", .port = 443 }, policy));
    try std.testing.expectError(error.MulticastControlBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "ff02::fb", .port = 443 }, policy));
    try std.testing.expectError(error.PublicDestinationBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "8.8.8.8", .port = 443 }, policy));
    try std.testing.expectError(error.PublicDestinationBlocked, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "2001:4860:4860::8888", .port = 443 }, policy));
    try std.testing.expectError(error.InterfaceNotAllowed, d.validate.validateDestination(.{ .protocol = .https, .interface = "wlan0", .address = "192.168.1.10", .port = 443 }, policy));
    try std.testing.expectError(error.PortNotAllowed, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "192.168.1.10", .port = 8443 }, policy));
    try std.testing.expectError(error.ProtocolNotAllowed, d.validate.validateDestination(.{ .protocol = .mdns, .interface = "eth0", .address = "192.168.1.10", .port = 443 }, policy));

    // IPv6 link-local control peers require explicit opt-in + matching scope.
    const link_local_policy = d.Policy{
        .allowed_interfaces = &interfaces,
        .allowed_ports = &ports,
        .allowed_protocols = &protocols,
        .allow_ipv6_link_local_peer = true,
    };
    try std.testing.expectError(error.ScopeRequired, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "fe80::1", .port = 443 }, link_local_policy));
    try d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "fe80::1%eth0", .port = 443 }, link_local_policy);
    try d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "fe80::1%2", .port = 443 }, link_local_policy);
    try std.testing.expectError(error.ScopeMismatch, d.validate.validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "fe80::1%wlan0", .port = 443 }, link_local_policy));

    // Scoped multicast is permitted only for mDNS/SSDP discovery.
    const discovery_ports = [_]d.PortRange{};
    const discovery_protocols = [_]d.Protocol{ .mdns, .ssdp };
    const discovery_policy = d.Policy{
        .allowed_interfaces = &interfaces,
        .allowed_ports = &discovery_ports,
        .allowed_protocols = &discovery_protocols,
        .allow_scoped_multicast_discovery = true,
    };
    try d.validate.validateDestination(.{ .protocol = .mdns, .interface = "eth0", .address = "224.0.0.251", .port = 5353, .is_discovery = true }, discovery_policy);
    try d.validate.validateDestination(.{ .protocol = .ssdp, .interface = "eth0", .address = "239.255.255.250", .port = 1900, .is_discovery = true }, discovery_policy);
    try d.validate.validateDestination(.{ .protocol = .mdns, .interface = "eth0", .address = "ff02::fb%eth0", .port = 5353, .is_discovery = true }, discovery_policy);
    try std.testing.expectError(error.ScopeRequired, d.validate.validateDestination(.{ .protocol = .mdns, .interface = "eth0", .address = "ff02::fb", .port = 5353, .is_discovery = true }, discovery_policy));
    try std.testing.expectError(error.ScopeMismatch, d.validate.validateDestination(.{ .protocol = .mdns, .interface = "eth0", .address = "ff02::fb%wlan0", .port = 5353, .is_discovery = true }, discovery_policy));
    try std.testing.expectError(error.DiscoveryTargetInvalid, d.validate.validateDestination(.{ .protocol = .mdns, .interface = "eth0", .address = "224.0.0.251", .port = 5354, .is_discovery = true }, discovery_policy));
    try std.testing.expectError(error.MulticastDiscoveryNotAllowed, d.validate.validateDestination(
        .{ .protocol = .mdns, .interface = "eth0", .address = "224.0.0.251", .port = 5353, .is_discovery = true },
        .{ .allowed_interfaces = &interfaces, .allowed_ports = &discovery_ports, .allowed_protocols = &discovery_protocols },
    ));

    // Redirects and file URLs are blocked.
    try std.testing.expectError(error.RedirectBlocked, d.validate.validateNoRedirect(302, null));
    try std.testing.expectError(error.RedirectBlocked, d.validate.validateNoRedirect(200, "http://192.168.1.10/next"));
    try std.testing.expectError(error.FileUrlBlocked, d.validate.validateNoRedirect(302, "file:///etc/passwd"));

    // Resolved peers: every DNS result and the connected peer are checked.
    const good_resolved = [_][]const u8{ "192.168.1.10", "192.168.1.11" };
    try d.validate.validateResolvedPeer(.{
        .interface = "eth0",
        .protocol = .https,
        .port = 443,
        .addresses = &good_resolved,
        .connected_address = "192.168.1.11",
    }, policy);
    const rebound = [_][]const u8{ "192.168.1.10", "8.8.8.8" };
    try std.testing.expectError(error.PublicDestinationBlocked, d.validate.validateResolvedPeer(.{
        .interface = "eth0",
        .protocol = .https,
        .port = 443,
        .addresses = &rebound,
        .connected_address = "192.168.1.10",
    }, policy));
    try std.testing.expectError(error.PeerNotResolved, d.validate.validateResolvedPeer(.{
        .interface = "eth0",
        .protocol = .https,
        .port = 443,
        .addresses = &good_resolved,
        .connected_address = "192.168.1.99",
    }, policy));
    const loopback_resolved = [_][]const u8{"127.0.0.1"};
    try std.testing.expectError(error.LoopbackBlocked, d.validate.validateResolvedPeer(.{
        .interface = "eth0",
        .protocol = .https,
        .port = 443,
        .addresses = &loopback_resolved,
        .connected_address = "127.0.0.1",
    }, policy));

    // Manual setup accepts a host + allowed port, never a URL or script.
    try d.validate.validateManualHost("192.168.1.10", 443, "eth0", .https, policy);
    try d.validate.validateManualHost("bridge.local", 443, "eth0", .https, policy);
    try std.testing.expectError(error.NotAHost, d.validate.validateManualHost("http://192.168.1.10/", 443, "eth0", .https, policy));
    try std.testing.expectError(error.NotAHost, d.validate.validateManualHost("192.168.1.10;rm -rf /", 443, "eth0", .https, policy));
    try std.testing.expectError(error.PortNotAllowed, d.validate.validateManualHost("192.168.1.10", 8443, "eth0", .https, policy));
    try std.testing.expectError(error.InterfaceNotAllowed, d.validate.validateManualHost("bridge.local", 443, "wlan0", .https, policy));
    try std.testing.expectError(error.PublicDestinationBlocked, d.validate.validateManualHost("8.8.8.8", 443, "eth0", .https, policy));

    // Legacy unauthenticated protocols need all three explicit acknowledgements.
    const legacy_base = d.Policy{
        .allowed_interfaces = &interfaces,
        .allowed_ports = &ports,
        .allowed_protocols = &protocols,
        .legacy_unauthenticated = true,
    };
    const legacy_dest = d.Destination{ .protocol = .https, .interface = "eth0", .address = "192.168.1.10", .port = 443 };
    try std.testing.expectError(error.LegacyUnauthenticatedNotOptedIn, d.validate.validateDestination(legacy_dest, legacy_base));
    try std.testing.expectError(error.LegacyUnauthenticatedNotOptedIn, d.validate.validateDestination(legacy_dest, .{
        .allowed_interfaces = &interfaces,
        .allowed_ports = &ports,
        .allowed_protocols = &protocols,
        .legacy_unauthenticated = true,
        .legacy_opt_in = .{ .explicit_local_opt_in = true, .restricted_iot_network = true, .visible_risk_indicator = false },
    }));
    try d.validate.validateDestination(legacy_dest, .{
        .allowed_interfaces = &interfaces,
        .allowed_ports = &ports,
        .allowed_protocols = &protocols,
        .legacy_unauthenticated = true,
        .legacy_opt_in = .{ .explicit_local_opt_in = true, .restricted_iot_network = true, .visible_risk_indicator = true },
    });
    try std.testing.expect(legacy_base.legacyRiskRequired());

    try std.testing.expectError(error.CredentialReuseUnverified, d.validate.validateCredentialForward(false, false, true));
    try std.testing.expectError(error.CredentialReuseUnverified, d.validate.validateCredentialForward(true, true, true));
    try std.testing.expectError(error.CredentialReuseUnverified, d.validate.validateCredentialForward(true, false, false));
    try d.validate.validateCredentialForward(true, false, true);
}

test "SSDP LOCATION is parsed, validated and never fetched" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const ports = [_]d.PortRange{ d.PortRange.single(80), d.PortRange.single(443) };
    const protocols = [_]d.Protocol{ .http, .https };
    const ssdp_index = [_]d.MatchIndexEntry{.{ .service = "urn:schemas-upnp-org:device:Basic:1", .driver_id = "hue", .driver_index = 0 }};
    const enabled = [_][]const u8{"hue"};
    var transport_probe = TransportProbe{};
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .ssdp = &ssdp_index },
        .transport = transport_probe.handle(),
        .policy = baseLanPolicy(&interfaces, &ports, &protocols),
    });
    defer engine.deinit();

    const valid =
        "HTTP/1.1 200 OK\r\n" ++
        "CACHE-CONTROL: max-age=120\r\n" ++
        "LOCATION: http://192.168.1.20:80/desc.xml\r\n" ++
        "USN: uuid:bridge-a\r\n" ++
        "ST: urn:schemas-upnp-org:device:Basic:1\r\n\r\n";
    const result = try engine.onSsdp("eth0", valid);
    try std.testing.expectEqual(d.IngestStatus.added, result.status);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    const view = snapshot.items[0];
    try std.testing.expectEqual(h.TransportKind.ssdp, view.advertisement.transport);
    try std.testing.expectEqualStrings("192.168.1.20", view.advertisement.addresses[0]);
    try std.testing.expectEqual(@as(?u16, 80), view.advertisement.port);
    try std.testing.expectEqualStrings("uuid:bridge-a", view.advertisement.instance_name);
    try std.testing.expectEqualStrings("urn:schemas-upnp-org:device:Basic:1", view.advertisement.service_type);
    try std.testing.expectEqualStrings("uuid:bridge-a", view.advertised_id.?);
    try std.testing.expect(view.stable_key);
    try std.testing.expect(!view.identity_verified);
    try std.testing.expect(!view.remote_control_allowed);
    try std.testing.expect(std.mem.find(u8, view.advertisement.attributes, "location=http://192.168.1.20:80/desc.xml") != null);

    const unsafe_locations = [_][]const u8{
        "file:///etc/passwd",
        "http://127.0.0.1/desc.xml",
        "http://169.254.169.254/latest/meta-data",
        "http://8.8.8.8/desc.xml",
        "http://224.0.0.251/desc.xml",
    };
    for (unsafe_locations) |location| {
        var buffer: [512]u8 = undefined;
        const packet = try std.fmt.bufPrint(
            &buffer,
            "HTTP/1.1 200 OK\r\nLOCATION: {s}\r\nUSN: uuid:bad-{d}\r\nST: urn:schemas-upnp-org:device:Basic:1\r\n\r\n",
            .{ location, @intFromPtr(location.ptr) },
        );
        _ = engine.onSsdp("eth0", packet) catch {};
    }
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    try std.testing.expectEqual(@as(usize, 0), transport_probe.calls);

    const malformed = "NOT AN SSDP MESSAGE\r\n\r\n";
    try std.testing.expectError(error.InvalidMessage, engine.onSsdp("eth0", malformed));
    try std.testing.expectEqual(@as(usize, 0), transport_probe.calls);

    // Unallowed interface packets are ignored.
    try std.testing.expectError(error.InterfaceNotAllowed, engine.onSsdp("wlan0", valid));
}

test "SSDP LOCATION validation applies per-integration protocol and port policy" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const ports = [_]d.PortRange{d.PortRange.single(443)};
    const protocols = [_]d.Protocol{.https};
    const integration_policies = [_]d.IntegrationPolicy{.{
        .integration_id = "hue",
        .policy = baseLanPolicy(&interfaces, &ports, &protocols),
    }};
    const ssdp_index = [_]d.MatchIndexEntry{.{ .service = "urn:hue:device:1", .driver_id = "hue", .driver_index = 0 }};
    const enabled = [_][]const u8{"hue"};
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .ssdp = &ssdp_index },
        .integration_policies = &integration_policies,
    });
    defer engine.deinit();

    const https_ok =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: https://192.168.1.20:443/desc.xml\r\n" ++
        "USN: uuid:secure-bridge\r\n" ++
        "ST: urn:hue:device:1\r\n\r\n";
    const accepted = try engine.onSsdp("eth0", https_ok);
    try std.testing.expectEqual(d.IngestStatus.added, accepted.status);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());

    const http_wrong_port =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: http://192.168.1.21:80/desc.xml\r\n" ++
        "USN: uuid:open-bridge\r\n" ++
        "ST: urn:hue:device:1\r\n\r\n";
    const rejected = try engine.onSsdp("eth0", http_wrong_port);
    try std.testing.expectEqual(d.IngestStatus.rejected_invalid, rejected.status);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());

    const https_wrong_port =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: https://192.168.1.22:8443/desc.xml\r\n" ++
        "USN: uuid:other-bridge\r\n" ++
        "ST: urn:hue:device:1\r\n\r\n";
    const port_rejected = try engine.onSsdp("eth0", https_wrong_port);
    try std.testing.expectEqual(d.IngestStatus.rejected_invalid, port_rejected.status);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
}

test "canonical Hue locator prefers the board ULA and does not authorize link-local IPv4" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0" }};
    const ula = "fdbb:c479:da2b:4da6:eeb5:faff:fea3:102f";
    const ipv4 = "169.254.10.59";
    var engine = d.Engine.init(allocator, .{
        .interfaces = &interfaces,
        .enabled_integrations = &.{"hue"},
        .index = .{ .mdns = &.{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 }} },
        .policy = .{ .allowed_interfaces = &interfaces, .allowed_ports = &.{d.PortRange.single(443)}, .allowed_protocols = &.{.https} },
    });
    defer engine.deinit();
    const ad = mdnsAd(&.{ ipv4, ula, "fe80::2", "8.8.8.8" }, "Hue", 443, "bridgeid=ecb5fafffea3102f", 0);
    _ = try engine.onAdvertisement(ad);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    const addresses = snapshot.items[0].advertisement.addresses;
    try std.testing.expectEqualStrings(ula, addresses[0]);
    try engine.validateDestinationForIntegration("hue", .{ .protocol = .https, .interface = "eth0", .address = addresses[0] });
    try std.testing.expectError(error.LinkLocalBlocked, engine.validateDestinationForIntegration("hue", .{ .protocol = .https, .interface = "eth0", .address = ipv4 }));
    var reversed = ad;
    reversed.addresses = &.{ "8.8.8.8", "fe80::2", ula, ipv4 };
    try std.testing.expectEqual(d.IngestStatus.duplicate_rate_limited, (try engine.onAdvertisement(reversed)).status);
}

test "duplicate announcements dedup, rate limit, mDNS parsing and cross-protocol separation" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const mdns_index = [_]d.MatchIndexEntry{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 }};
    const ssdp_index = [_]d.MatchIndexEntry{.{ .service = "urn:hue:device:1", .driver_id = "hue", .driver_index = 0 }};
    const enabled = [_][]const u8{"hue"};
    var tally = EventTally{};
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index, .ssdp = &ssdp_index },
        .events = tally.callbackValue(),
    });
    defer engine.deinit();

    const addresses = [_][]const u8{"192.168.1.10"};
    const ad = mdnsAd(&addresses, "Living Room", 443, "id=1", 0);
    const first = try engine.onAdvertisement(ad);
    try std.testing.expectEqual(d.IngestStatus.added, first.status);
    try std.testing.expect(first.key != null);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    const view = snapshot.items[0];
    try std.testing.expectEqualStrings("_hue._tcp.local.", view.advertisement.service_type);
    try std.testing.expectEqualStrings("living room.", view.advertisement.instance_name);
    try std.testing.expectEqualStrings("192.168.1.10", view.advertisement.addresses[0]);
    try std.testing.expect(view.key[0] == 'p');
    try std.testing.expect(!view.remote_control_allowed);
    try std.testing.expectEqual(@as(usize, 1), tally.count(.candidate_added));

    // Uppercase/trailing-dot variant within the rate-limit window.
    const variant = mdnsAd(&addresses, "LIVING ROOM.", 443, "id=1", 0);
    const second = try engine.onAdvertisement(variant);
    try std.testing.expectEqual(d.IngestStatus.duplicate_rate_limited, second.status);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    try std.testing.expectEqual(@as(u64, 1), engine.stats.announcements_rate_limited);

    engine.tickAt(2500);
    const third = try engine.onAdvertisement(ad);
    try std.testing.expectEqual(d.IngestStatus.unchanged, third.status);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    snapshot.deinit();
    snapshot = try engine.snapshot(allocator);
    try std.testing.expectEqual(@as(u64, 3), snapshot.items[0].announcement_count);
    try std.testing.expectEqual(@as(usize, 1), tally.count(.candidate_added));

    // Multiple mDNS packets announcing the same service keep one candidate.
    const packet = try buildMdnsFixture(allocator, 120);
    defer allocator.free(packet);
    _ = try engine.onMdnsPacket("eth0", packet);
    _ = try engine.onMdnsPacket("eth0", packet);
    snapshot.deinit();
    snapshot = try engine.snapshot(allocator);
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    try std.testing.expectEqualStrings("_hue._tcp.local.", snapshot.items[0].advertisement.service_type);
    try std.testing.expectEqual(@as(usize, 2), snapshot.items[0].advertisement.addresses.len);
    try std.testing.expectEqualStrings("192.168.1.10", snapshot.items[0].advertisement.addresses[0]);
    try std.testing.expectEqualStrings("fe80::1%eth0", snapshot.items[0].advertisement.addresses[1]);

    // Cross-protocol advertisements with the same name/address are never merged.
    const ssdp_addresses = [_][]const u8{"192.168.1.10"};
    const ssdp_ad = h.Advertisement{
        .transport = .ssdp,
        .interface = "eth0",
        .service_type = "urn:hue:device:1",
        .instance_name = "living room.",
        .addresses = &ssdp_addresses,
        .port = 443,
        .attributes = "usn=uuid:x",
    };
    const ssdp_result = try engine.onAdvertisement(ssdp_ad);
    try std.testing.expectEqual(d.IngestStatus.added, ssdp_result.status);
    snapshot.deinit();
    snapshot = try engine.snapshot(allocator);
    var mdns_count: usize = 0;
    var ssdp_count: usize = 0;
    var duplicate_flags: usize = 0;
    for (snapshot.items) |item| {
        if (item.advertisement.transport == .mdns) mdns_count += 1;
        if (item.advertisement.transport == .ssdp) ssdp_count += 1;
        if (item.possible_duplicate) duplicate_flags += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), mdns_count);
    try std.testing.expectEqual(@as(usize, 1), ssdp_count);
    try std.testing.expect(duplicate_flags >= 2);
    try std.testing.expect(tally.count(.duplicate_suspected) >= 1);
}

test "mDNS joins split instances and hosts in either order without crossing interfaces or extending TTLs" {
    const allocator = std.testing.allocator;
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1_000,
        .interfaces = &.{ .{ .name = "eth0" }, .{ .name = "eth1" } },
        .enabled_integrations = &.{"hue"},
        .index = .{ .mdns = &.{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 3 }} },
    });
    defer engine.deinit();

    const ptr = try buildPtrOnly(allocator, "Bridge", 60);
    defer allocator.free(ptr);
    var builder = try DnsBuilder.init(allocator);
    defer builder.deinit();
    try builder.addSrv("BRIDGE._hue._tcp.local.", 443, "Target.local.", 45);
    const srv = try builder.finish();
    defer allocator.free(srv);
    var info = try DnsBuilder.init(allocator);
    defer info.deinit();
    try info.addTxt("bridge._hue._tcp.local.", &.{"id=00123"}, 30);
    const txt = try info.finish();
    defer allocator.free(txt);
    var host = try DnsBuilder.init(allocator);
    defer host.deinit();
    try host.addA("TARGET.LOCAL.", .{ 192, 168, 1, 21 }, 5);
    const addr = try host.finish();
    defer allocator.free(addr);
    var host6 = try DnsBuilder.init(allocator);
    defer host6.deinit();
    try host6.addAaaa("target.local.", .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, 40);
    const addr6 = try host6.finish();
    defer allocator.free(addr6);

    try std.testing.expectEqual(@as(usize, 0), try engine.onMdnsPacket("eth1", addr));
    _ = try engine.onMdnsPacket("eth0", ptr);
    _ = try engine.onMdnsPacket("eth0", srv);
    _ = try engine.onMdnsPacket("eth0", txt);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    try std.testing.expectEqual(@as(usize, 0), snapshot.items[0].advertisement.addresses.len);
    try std.testing.expectEqual(@as(?u16, 443), snapshot.items[0].advertisement.port);
    try std.testing.expectEqualStrings("id=00123", snapshot.items[0].advertisement.attributes);

    engine.tickAt(2_000);
    try std.testing.expectEqual(@as(usize, 1), try engine.onMdnsPacket("eth0", addr));
    _ = try engine.onMdnsPacket("eth0", addr6);
    _ = try engine.onMdnsPacket("eth1", srv);
    _ = try engine.onMdnsPacket("eth1", txt);
    _ = try engine.onMdnsPacket("eth1", ptr);
    snapshot.deinit();
    snapshot = try engine.snapshot(allocator);
    try std.testing.expectEqual(@as(usize, 2), snapshot.items.len);
    for (snapshot.items) |item| {
        const ad = item.advertisement;
        try std.testing.expectEqual(@as(?u16, 443), ad.port);
        try std.testing.expectEqualStrings("id=00123", ad.attributes);
        try std.testing.expectEqualStrings("192.168.1.21", ad.addresses[0]);
        if (std.mem.eql(u8, ad.interface, "eth0")) {
            try std.testing.expectEqual(@as(usize, 2), ad.addresses.len);
            try std.testing.expectEqualStrings("fe80::2%eth0", ad.addresses[1]);
            try std.testing.expectEqual(@as(u64, 7_000), ad.expires_mono_ms);
        } else {
            try std.testing.expectEqual(@as(usize, 1), ad.addresses.len);
            try std.testing.expectEqual(@as(u64, 6_000), ad.expires_mono_ms);
        }
    }

    engine.tickAt(7_000);
    _ = try engine.onMdnsPacket("eth0", srv);
    _ = try engine.onMdnsPacket("eth1", srv);
    snapshot.deinit();
    snapshot = try engine.snapshot(allocator);
    for (snapshot.items) |item| {
        const ad = item.advertisement;
        if (std.mem.eql(u8, ad.interface, "eth0")) {
            try std.testing.expectEqual(@as(usize, 1), ad.addresses.len);
            try std.testing.expectEqualStrings("fe80::2%eth0", ad.addresses[0]);
            try std.testing.expectEqual(@as(u64, 31_000), ad.expires_mono_ms);
        } else try std.testing.expectEqual(@as(usize, 0), ad.addresses.len);
    }
    const goodbye = try buildPtrOnly(allocator, "Bridge", 0);
    defer allocator.free(goodbye);
    _ = try engine.onMdnsPacket("eth0", goodbye);
    _ = try engine.onMdnsPacket("eth0", addr);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
}

test "mDNS host cache is bounded and frees expired addresses before accepting another host" {
    const allocator = std.testing.allocator;
    var engine = d.Engine.init(allocator, .{
        .interfaces = &.{.{ .name = "eth0" }},
        .enabled_integrations = &.{"hue"},
        .index = .{ .mdns = &.{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 3 }} },
        .limits = .{ .max_candidates = 1 },
    });
    defer engine.deinit();
    var builder = try DnsBuilder.init(allocator);
    defer builder.deinit();
    try builder.addA("other.local.", .{ 192, 168, 1, 2 }, 1);
    const unrelated = try builder.finish();
    defer allocator.free(unrelated);
    const bridge = try buildMdnsFixture(allocator, 60);
    defer allocator.free(bridge);
    _ = try engine.onMdnsPacket("eth0", unrelated);
    try std.testing.expectError(error.TooManyRecords, engine.onMdnsPacket("eth0", bridge));
    try std.testing.expectEqual(@as(usize, 0), engine.candidateCount());
    engine.tickAt(1_000);
    _ = try engine.onMdnsPacket("eth0", bridge);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    try std.testing.expectEqual(@as(usize, 2), snapshot.items[0].advertisement.addresses.len);
}

test "TTL expiry, withdrawal and configured locator persistence" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const mdns_index = [_]d.MatchIndexEntry{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 }};
    const enabled = [_][]const u8{"hue"};
    var tally = EventTally{};
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
        .events = tally.callbackValue(),
    });
    defer engine.deinit();

    const short_packet = try buildPtrOnly(allocator, "Short", 1);
    defer allocator.free(short_packet);
    _ = try engine.onMdnsPacket("eth0", short_packet);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    engine.tickAt(1999);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    engine.tickAt(2000);
    try std.testing.expectEqual(@as(usize, 0), engine.candidateCount());
    try std.testing.expectEqual(@as(u64, 1), engine.stats.pending_expired);
    try std.testing.expectEqual(@as(usize, 1), tally.count(.pending_expired));

    // Withdrawal removes a pending candidate.
    const withdraw_packet = try buildMdnsFixture(allocator, 60);
    defer allocator.free(withdraw_packet);
    engine.tickAt(3000);
    _ = try engine.onMdnsPacket("eth0", withdraw_packet);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    const affected = engine.onWithdraw(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_hue._tcp.local.",
        .instance_name = "Living Room",
    });
    try std.testing.expectEqual(@as(usize, 1), affected);
    try std.testing.expectEqual(@as(usize, 0), engine.candidateCount());
    try std.testing.expectEqual(@as(usize, 1), tally.count(.pending_withdrawn));

    // A configured/verified locator survives TTL expiry and withdrawal.
    const addresses = [_][]const u8{"192.168.1.10"};
    const verified_ad = mdnsAd(&addresses, "Bridge", 443, "id=42", 0);
    try engine.seedVerified("hue", "bridge-42", verified_ad);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    const key = try allocator.dupe(u8, snapshot.items[0].key);
    defer allocator.free(key);
    try std.testing.expect(snapshot.items[0].identity_verified);
    try std.testing.expect(engine.credentialReuseAllowed(key));
    try std.testing.expect(!snapshot.items[0].remote_control_allowed);
    snapshot.deinit();

    const stale_affected = engine.onWithdraw(.{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_hue._tcp.local.",
        .instance_name = "Bridge",
    });
    try std.testing.expectEqual(@as(usize, 1), stale_affected);
    snapshot = try engine.snapshot(allocator);
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    try std.testing.expect(!snapshot.items[0].active);
    try std.testing.expect(snapshot.items[0].withdrawn);
    try std.testing.expectEqualStrings("192.168.1.10", snapshot.items[0].advertisement.addresses[0]);
    try std.testing.expectEqual(@as(usize, 1), tally.count(.locator_stale));

    // A fresh announcement at the same endpoint reactivates the locator.
    engine.tickAt(4000);
    _ = try engine.onAdvertisement(verified_ad);
    snapshot.deinit();
    snapshot = try engine.snapshot(allocator);
    try std.testing.expect(snapshot.items[0].active);
    try std.testing.expect(!snapshot.items[0].withdrawn);
}

test "scan semantics: 10 s bound, 30 s cooldown reuse, incremental results and cancellation" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const mdns_index = [_]d.MatchIndexEntry{
        .{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 },
        .{ .service = "_other._tcp.local.", .driver_id = "other", .driver_index = 1 },
    };
    const ssdp_index = [_]d.MatchIndexEntry{
        .{ .service = "urn:hue:device:1", .driver_id = "hue", .driver_index = 0 },
        .{ .service = "urn:other:device:1", .driver_id = "other", .driver_index = 1 },
    };
    const enabled = [_][]const u8{"hue"};
    var mdns_backend = d.FakeBackend.init(allocator, .builtin_mdns);
    defer mdns_backend.deinit();
    var ssdp_backend = d.FakeBackend.init(allocator, .ssdp);
    defer ssdp_backend.deinit();
    const backends = [_]d.Backend{ mdns_backend.asBackend(), ssdp_backend.asBackend() };
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index, .ssdp = &ssdp_index },
        .backends = &backends,
    });
    defer engine.deinit();

    const started = try engine.startScan();
    try std.testing.expect(started == .started);
    const scan1 = started.started;
    try std.testing.expectEqual(@as(usize, 1), mdns_backend.start_count);
    try std.testing.expectEqual(@as(usize, 1), ssdp_backend.start_count);
    try std.testing.expectEqual(@as(usize, 1), mdns_backend.refresh_count);
    try std.testing.expectEqual(@as(usize, 1), ssdp_backend.refresh_count);
    try std.testing.expectEqual(@as(usize, 1), mdns_backend.start_requests.items[0].mdns_services.len);
    try std.testing.expectEqualStrings("_hue._tcp.local.", mdns_backend.start_requests.items[0].mdns_services[0]);
    try std.testing.expectEqual(@as(usize, 1), ssdp_backend.start_requests.items[0].ssdp_types.len);
    try std.testing.expectEqualStrings("urn:hue:device:1", ssdp_backend.start_requests.items[0].ssdp_types[0]);
    try std.testing.expectEqual(@as(u64, 11_000), mdns_backend.refresh_requests.items[0].deadline_mono_ms);

    // Results appear incrementally during the bounded scan window.
    const packet = try buildMdnsFixture(allocator, 120);
    defer allocator.free(packet);
    try mdns_backend.injectMdnsPacket("eth0", packet);
    engine.tickAt(2000);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    const active_status = engine.scanStatus();
    try std.testing.expectEqual(d.ScanState.active, active_status.state);
    try std.testing.expectEqual(@as(usize, 1), active_status.results_added);

    const during_scan = try engine.startScan();
    try std.testing.expect(during_scan == .reused);
    try std.testing.expectEqual(scan1, during_scan.reused);
    try std.testing.expectEqual(@as(usize, 1), mdns_backend.refresh_count);
    try std.testing.expectEqual(@as(usize, 1), ssdp_backend.refresh_count);

    engine.tickAt(10_999);
    try std.testing.expectEqual(d.ScanState.active, engine.scanStatus().state);
    engine.tickAt(11_000);
    try std.testing.expectEqual(d.ScanState.completed, engine.scanStatus().state);
    try std.testing.expectEqual(scan1, engine.scanStatus().id.?);

    // Cooldown reuses the completed scan ID until 30 s after start.
    engine.tickAt(12_000);
    const cooldown = try engine.startScan();
    try std.testing.expect(cooldown == .reused);
    try std.testing.expectEqual(scan1, cooldown.reused);
    try std.testing.expectEqual(@as(usize, 1), mdns_backend.refresh_count);
    try std.testing.expect(engine.scanStatus().cooldown_remaining_ms > 0);

    engine.tickAt(31_000);
    const second = try engine.startScan();
    try std.testing.expect(second == .started);
    const scan2 = second.started;
    try std.testing.expect(scan2 != scan1);
    try std.testing.expectEqual(@as(usize, 2), mdns_backend.refresh_count);
    try std.testing.expectEqual(@as(usize, 1), mdns_backend.start_count);

    // Cancellation stops the active scan and allows an immediate fresh scan.
    try std.testing.expect(!engine.cancelScan(scan1));
    try std.testing.expect(engine.cancelScan(scan2));
    try std.testing.expectEqual(d.ScanState.cancelled, engine.scanStatus().state);
    engine.tickAt(41_000);
    try std.testing.expectEqual(d.ScanState.cancelled, engine.scanStatus().state);
    try std.testing.expect(!engine.isScanActive());
    const third = try engine.startScan();
    try std.testing.expect(third == .started);
    try std.testing.expect(third.started != scan2);
    try std.testing.expectEqual(@as(usize, 3), engine.stats.scans_started);
    try std.testing.expect(engine.stats.scans_reused >= 2);
    try std.testing.expectEqual(@as(usize, 3), ssdp_backend.refresh_count);
}

test "candidate capacity and per-record metadata caps fail closed" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const mdns_index = [_]d.MatchIndexEntry{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 }};
    const enabled = [_][]const u8{"hue"};
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
    });
    defer engine.deinit();

    const addresses = [_][]const u8{"192.168.1.10"};
    var index: usize = 0;
    while (index < 256) : (index += 1) {
        var name_buffer: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buffer, "bridge-{d}", .{index});
        const ad = mdnsAd(&addresses, name, 443, "id=x", 0);
        const result = try engine.onAdvertisement(ad);
        try std.testing.expectEqual(d.IngestStatus.added, result.status);
    }
    try std.testing.expectEqual(@as(usize, 256), engine.candidateCount());
    try std.testing.expectEqual(@as(usize, 256), engine.pendingCandidateCount());

    const overflow_ad = mdnsAd(&addresses, "bridge-256", 443, "id=x", 0);
    const overflow = try engine.onAdvertisement(overflow_ad);
    try std.testing.expectEqual(d.IngestStatus.rejected_capacity, overflow.status);
    try std.testing.expectEqual(@as(usize, 256), engine.candidateCount());
    try std.testing.expectEqual(@as(u64, 1), engine.stats.candidates_rejected_capacity);

    // Per-record normalized metadata is capped at 8 KiB.
    var meta_engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
    });
    defer meta_engine.deinit();
    const big_ok_buffer = try allocator.alloc(u8, 8100);
    defer allocator.free(big_ok_buffer);
    @memset(big_ok_buffer, 'a');
    const ok_ad = mdnsAd(&addresses, "meta-ok", 443, big_ok_buffer, 0);
    const ok_result = try meta_engine.onAdvertisement(ok_ad);
    try std.testing.expectEqual(d.IngestStatus.added, ok_result.status);

    const too_big_buffer = try allocator.alloc(u8, 8300);
    defer allocator.free(too_big_buffer);
    @memset(too_big_buffer, 'b');
    const too_big_ad = mdnsAd(&addresses, "meta-too-big", 443, too_big_buffer, 0);
    const rejected = try meta_engine.onAdvertisement(too_big_ad);
    try std.testing.expectEqual(d.IngestStatus.rejected_metadata, rejected.status);
    try std.testing.expectEqual(@as(usize, 1), meta_engine.candidateCount());
    try std.testing.expectEqual(@as(u64, 1), meta_engine.stats.candidates_rejected_metadata);
}

test "advertised-ID hints, identify hooks and vendor discover hooks" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const mdns_index = [_]d.MatchIndexEntry{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 }};
    const enabled = [_][]const u8{"hue"};
    var identify_state = IdentifyFixture{ .external_id = "bridge-42", .model = "Hue Bridge" };
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
        .hooks = .{ .identify_ctx = &identify_state, .identify = identifyHook },
    });
    defer engine.deinit();

    const addresses = [_][]const u8{"192.168.1.10"};
    const first = mdnsAd(&addresses, "Bridge A", 443, "id=42", 0);
    const result = try engine.onAdvertisement(first);
    try std.testing.expectEqual(d.IngestStatus.added, result.status);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    try std.testing.expect(snapshot.items[0].stable_key);
    try std.testing.expect(snapshot.items[0].key[0] == 's');
    try std.testing.expectEqualStrings("bridge-42", snapshot.items[0].advertised_id.?);
    try std.testing.expectEqualStrings("bridge-42", snapshot.items[0].hint.?.external_id.?);
    try std.testing.expectEqualStrings("Hue Bridge", snapshot.items[0].hint.?.model.?);
    try std.testing.expect(identify_state.calls >= 1);
    snapshot.deinit();

    // Same advertised ID from a different instance name stays one candidate
    // and marks the unverified locator change for local review.
    const second = mdnsAd(&addresses, "Bridge B", 443, "id=42", 0);
    const second_result = try engine.onAdvertisement(second);
    try std.testing.expectEqual(d.IngestStatus.updated, second_result.status);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    snapshot = try engine.snapshot(allocator);
    try std.testing.expectEqualStrings("bridge-42", snapshot.items[0].advertised_id.?);
    try std.testing.expectEqualStrings("bridge b.", snapshot.items[0].advertisement.instance_name);
    try std.testing.expect(snapshot.items[0].possible_duplicate);

    // Generated registry service_index shape + identify adapter.
    var fixture_index = try d.indexFromGenerated(allocator, fixture_registry.service_index);
    defer fixture_index.deinit();
    const sample_enabled = [_][]const u8{"sample"};
    var sample_engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &sample_enabled,
        .index = fixture_index.serviceIndex(),
        .hooks = .{ .identify = identifyViaFixture },
    });
    defer sample_engine.deinit();
    const sample_addresses = [_][]const u8{"192.168.1.20"};
    const sample_ad = h.Advertisement{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_sample._tcp.local.",
        .instance_name = "Fixture 1",
        .addresses = &sample_addresses,
        .port = 8080,
        .attributes = "fixture",
    };
    const sample_result = try sample_engine.onAdvertisement(sample_ad);
    try std.testing.expectEqual(d.IngestStatus.added, sample_result.status);
    var sample_snapshot = try sample_engine.snapshot(allocator);
    defer sample_snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), sample_snapshot.items.len);
    try std.testing.expectEqualStrings("fixture 1.", sample_snapshot.items[0].advertised_id.?);
    try std.testing.expectEqualStrings("sample-v1", sample_snapshot.items[0].hint.?.model.?);

    // Vendor discover hook gets the host DiscoveryContext and fake transport.
    const vendor_index = [_]d.MatchIndexEntry{.{ .service = "sample-vendor", .driver_id = "vendorx", .driver_index = 7 }};
    const vendor_enabled = [_][]const u8{"vendorx"};
    var vendor_hook = VendorHookFixture{};
    var transport_probe = TransportProbe{};
    var vendor_backend = d.FakeBackend.init(allocator, .builtin_mdns);
    defer vendor_backend.deinit();
    const backends = [_]d.Backend{vendor_backend.asBackend()};
    var vendor_engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &vendor_enabled,
        .index = .{ .vendor = &vendor_index },
        .hooks = .{ .discover_ctx = &vendor_hook, .discover = VendorHookFixture.discover },
        .transport = transport_probe.handle(),
        .backends = &backends,
    });
    defer vendor_engine.deinit();
    const scan_start = try vendor_engine.startScan();
    try std.testing.expect(scan_start == .started);
    try std.testing.expectEqual(@as(usize, 0), vendor_hook.calls);
    vendor_engine.tickAt(1000);
    try std.testing.expectEqual(@as(usize, 1), vendor_hook.calls);
    try std.testing.expectEqual(@as(usize, 7), vendor_hook.last_driver_index);
    try std.testing.expectEqual(@as(usize, 1), vendor_hook.interfaces_len);
    try std.testing.expectEqualStrings("eth0", vendor_hook.interface_name);
    try std.testing.expectEqual(@as(u64, 11_000), vendor_hook.deadline_mono_ms);
    try std.testing.expectEqual(@as(usize, 256), vendor_hook.max_candidates);
    try std.testing.expectEqual(@as(usize, 8 * 1024), vendor_hook.max_metadata_bytes);
    try std.testing.expectEqual(@as(usize, 1), transport_probe.calls);
    try std.testing.expectEqualStrings("vendor-probe", transport_probe.last_key);
    try std.testing.expectEqual(@as(usize, 1), vendor_hook.transport_calls);
    var vendor_snapshot = try vendor_engine.snapshot(allocator);
    defer vendor_snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), vendor_snapshot.items.len);
    try std.testing.expectEqualStrings("vendorx", vendor_snapshot.items[0].integration_id);
    try std.testing.expectEqualStrings("vendor-1", vendor_snapshot.items[0].advertisement.instance_name);
    try std.testing.expect(!vendor_snapshot.items[0].remote_control_allowed);

    // Hook runs once per scan; cancellation before the tick prevents invocation.
    vendor_engine.tickAt(2000);
    try std.testing.expectEqual(@as(usize, 1), vendor_hook.calls);
    vendor_engine.tickAt(31_000);
    const next_scan = try vendor_engine.startScan();
    try std.testing.expect(next_scan == .started);
    try std.testing.expect(vendor_engine.cancelScan(next_scan.started));
    vendor_engine.tickAt(31_000);
    try std.testing.expectEqual(@as(usize, 1), vendor_hook.calls);
    try std.testing.expectEqual(@as(usize, 1), transport_probe.calls);
}

test "changed-endpoint claims gate credential reuse until verified" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const mdns_index = [_]d.MatchIndexEntry{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 7 }};
    const enabled = [_][]const u8{"hue"};
    var identify_state = IdentifyFixture{ .external_id = "bridge-42", .model = "Hue Bridge" };
    var tally = EventTally{};
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
        .hooks = .{ .identify_ctx = &identify_state, .identify = identifyHook },
        .events = tally.callbackValue(),
    });
    defer engine.deinit();

    const old_addresses = [_][]const u8{"192.168.1.10"};
    const verified_ad = mdnsAd(&old_addresses, "Bridge", 443, "id=42", 0);
    try engine.seedVerified("hue", "bridge-42", verified_ad);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    try std.testing.expectEqual(@as(usize, 7), snapshot.items[0].driver_index);
    try std.testing.expectError(error.InvalidConfig, engine.seedVerified("unknown", "bridge-42", verified_ad));
    const key = try allocator.dupe(u8, snapshot.items[0].key);
    defer allocator.free(key);
    try std.testing.expect(snapshot.items[0].identity_verified);
    try std.testing.expect(engine.credentialReuseAllowed(key));
    try std.testing.expect(!snapshot.items[0].remote_control_allowed);
    snapshot.deinit();

    // Claim from a different endpoint keeps the previous verified locator.
    const new_addresses = [_][]const u8{"192.168.1.99"};
    const claim = mdnsAd(&new_addresses, "Bridge", 443, "id=42", 0);
    engine.tickAt(2000);
    const result = try engine.onAdvertisement(claim);
    try std.testing.expectEqual(d.IngestStatus.verification_required, result.status);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    snapshot = try engine.snapshot(allocator);
    const view = snapshot.findKey(key).?;
    try std.testing.expectEqualStrings("192.168.1.10", view.advertisement.addresses[0]);
    try std.testing.expectEqualStrings("192.168.1.99", view.pending_advertisement.?.addresses[0]);
    try std.testing.expect(view.endpoint_verification_required);
    try std.testing.expect(view.possible_duplicate);
    try std.testing.expect(!engine.credentialReuseAllowed(key));
    try std.testing.expectError(error.CredentialReuseUnverified, d.validate.validateCredentialForward(true, true, false));
    try std.testing.expectEqual(@as(usize, 1), tally.count(.verification_required));
    snapshot.deinit();

    // Rejecting the claim preserves the verified endpoint.
    try std.testing.expect(engine.rejectEndpointChange(key));
    try std.testing.expect(engine.credentialReuseAllowed(key));
    snapshot = try engine.snapshot(allocator);
    try std.testing.expect(snapshot.findKey(key).?.pending_advertisement == null);
    try std.testing.expectEqualStrings("192.168.1.10", snapshot.findKey(key).?.advertisement.addresses[0]);
    snapshot.deinit();

    // Confirming accepts the replacement endpoint only after local review.
    engine.tickAt(4000);
    const claim_again = try engine.onAdvertisement(claim);
    try std.testing.expectEqual(d.IngestStatus.verification_required, claim_again.status);
    try std.testing.expect(engine.confirmEndpointChange(key));
    try std.testing.expect(engine.credentialReuseAllowed(key));
    snapshot = try engine.snapshot(allocator);
    const updated = snapshot.findKey(key).?;
    try std.testing.expectEqualStrings("192.168.1.99", updated.advertisement.addresses[0]);
    try std.testing.expect(updated.pending_advertisement == null);
    try std.testing.expect(!updated.endpoint_verification_required);
    try std.testing.expectEqual(@as(usize, 1), tally.count(.locator_updated));
    snapshot.deinit();
    // At boot a known locator is seeded with the external ID for a label.
    // A real DNS-SD label and additional addresses are not a new TLS peer.
    const expanded = mdnsAd(&.{ "169.254.10.59", "192.168.1.11", "192.168.1.99" }, "Hue Bridge", 443, "id=42", 0);
    _ = try engine.onAdvertisement(expanded);
    try std.testing.expect(engine.credentialReuseAllowed(key));
    snapshot = try engine.snapshot(allocator);
    const pinned = snapshot.findKey(key).?;
    try std.testing.expect(pinned.pending_advertisement == null);
    try std.testing.expectEqual(@as(usize, 1), pinned.advertisement.addresses.len);
    try std.testing.expectEqualStrings("192.168.1.99", pinned.advertisement.addresses[0]);
    snapshot.deinit();

    // Verifying a fresh candidate never auto-grants remote control.
    engine.tickAt(6000);
    identify_state.external_id = "bridge-77";
    const new_instance_addresses = [_][]const u8{"192.168.1.77"};
    const new_ad = mdnsAd(&new_instance_addresses, "Bridge New", 443, "id=77", 0);
    const new_result = try engine.onAdvertisement(new_ad);
    try std.testing.expectEqual(d.IngestStatus.added, new_result.status);
    const new_key = try allocator.dupe(u8, new_result.key.?);
    defer allocator.free(new_key);
    try std.testing.expect(!engine.credentialReuseAllowed(new_key));
    try std.testing.expect(engine.verifyCandidate(new_key));
    try std.testing.expect(engine.credentialReuseAllowed(new_key));
    snapshot = try engine.snapshot(allocator);
    const verified_new = snapshot.findKey(new_key).?;
    try std.testing.expect(verified_new.identity_verified);
    try std.testing.expect(!verified_new.remote_control_allowed);
    try std.testing.expectEqual(@as(usize, 1), tally.count(.locator_verified));
}

test "provisional candidate rekeys to stable advertised ID without duplicating" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const mdns_index = [_]d.MatchIndexEntry{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 }};
    const enabled = [_][]const u8{"hue"};
    var identify_state = IdentifyFixture{};
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
        .hooks = .{ .identify_ctx = &identify_state, .identify = identifyHook },
    });
    defer engine.deinit();
    const addresses = [_][]const u8{"192.168.1.10"};
    const ad = mdnsAd(&addresses, "Bridge A", 443, "id=1", 0);
    const first = try engine.onAdvertisement(ad);
    try std.testing.expectEqual(d.IngestStatus.added, first.status);
    var snapshot = try engine.snapshot(allocator);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    try std.testing.expect(snapshot.items[0].key[0] == 'p');
    snapshot.deinit();

    identify_state.external_id = "bridge-42";
    engine.tickAt(3000);
    const second = try engine.onAdvertisement(ad);
    try std.testing.expectEqual(d.IngestStatus.updated, second.status);
    try std.testing.expectEqual(@as(usize, 1), engine.candidateCount());
    snapshot = try engine.snapshot(allocator);
    try std.testing.expectEqual(@as(usize, 1), snapshot.items.len);
    try std.testing.expect(snapshot.items[0].key[0] == 's');
    try std.testing.expect(snapshot.items[0].stable_key);
    try std.testing.expectEqualStrings("bridge-42", snapshot.items[0].advertised_id.?);
    try std.testing.expectEqualStrings("bridge-42", snapshot.items[0].hint.?.external_id.?);
}

test "BLE matcher index filters by enablement and requires all fields" {
    const allocator = std.testing.allocator;
    const uuid = [_]u8{ 0x00, 0x00, 0x18, 0x0F, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB };
    const data = [_]u8{ 0x01, 0x02 };
    const ble_index = [_]d.BleIndexEntry{
        .{ .service_uuid = uuid, .company_id = 0x1234, .manufacturer_prefix = &.{0x01}, .driver_id = "sensor", .driver_index = 0 },
        .{ .company_id = 0x1234, .manufacturer_prefix = &.{0x01}, .driver_id = "disabled", .driver_index = 1 },
    };
    const enabled = [_][]const u8{"sensor"};
    var engine = d.Engine.init(allocator, .{
        .interfaces = &.{},
        .enabled_integrations = &enabled,
        .index = .{ .ble = &ble_index },
    });
    defer engine.deinit();
    const report = h.BleReport{
        .address = "aa:bb:cc:dd:ee:ff",
        .service_uuids = &.{uuid},
        .manufacturer_records = &.{.{ .company_id = 0x1234, .data = &data }},
        .last_seen_mono_ms = 1,
    };
    var matches: [4]d.BleIndexEntry = undefined;
    const found = engine.matchingBleEntries(report, &matches);
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings("sensor", found[0].driver_id);

    const wrong_company = h.BleReport{
        .address = "aa:bb:cc:dd:ee:ff",
        .service_uuids = &.{uuid},
        .manufacturer_records = &.{.{ .company_id = 0x9999, .data = &data }},
        .last_seen_mono_ms = 2,
    };
    try std.testing.expectEqual(@as(usize, 0), engine.matchingBleEntries(wrong_company, &matches).len);
}

const QueryRecorder = struct {
    allocator: std.mem.Allocator,
    packets: std.ArrayList(struct { interface: []u8, packet: []u8 }) = .empty,

    fn deinit(self: *QueryRecorder) void {
        for (self.packets.items) |entry| {
            self.allocator.free(entry.interface);
            self.allocator.free(entry.packet);
        }
        self.packets.deinit(self.allocator);
    }

    fn send(ptr: ?*anyopaque, interface: []const u8, packet: []const u8) h.DriverError!void {
        const self: *QueryRecorder = @ptrCast(@alignCast(ptr.?));
        const interface_copy = self.allocator.dupe(u8, interface) catch return error.OutOfMemory;
        const packet_copy = self.allocator.dupe(u8, packet) catch {
            self.allocator.free(interface_copy);
            return error.OutOfMemory;
        };
        self.packets.append(self.allocator, .{ .interface = interface_copy, .packet = packet_copy }) catch {
            self.allocator.free(interface_copy);
            self.allocator.free(packet_copy);
            return error.OutOfMemory;
        };
    }
};

test "builtin codec backend builds targeted mDNS and SSDP queries" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const enabled = [_][]const u8{"hue"};
    const mdns_index = [_]d.MatchIndexEntry{
        .{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 },
        .{ .service = "_other._tcp.local.", .driver_id = "other", .driver_index = 1 },
    };
    var query_recorder = QueryRecorder{ .allocator = allocator };
    defer query_recorder.deinit();
    var mdns_backend = d.CodecBackend.init(allocator, .builtin_mdns);
    defer mdns_backend.deinit();
    mdns_backend.setSender(&query_recorder, QueryRecorder.send);
    const mdns_backends = [_]d.Backend{mdns_backend.asBackend()};
    var mdns_engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
        .backends = &mdns_backends,
    });
    defer mdns_engine.deinit();
    _ = try mdns_engine.startScan();
    try std.testing.expectEqual(@as(usize, 1), mdns_backend.queries_built);
    try std.testing.expectEqual(@as(usize, 1), mdns_backend.fake.refresh_count);
    try std.testing.expectEqual(@as(usize, 1), query_recorder.packets.items.len);
    const mdn_query = query_recorder.packets.items[0];
    try std.testing.expectEqualStrings("eth0", mdn_query.interface);
    try std.testing.expect(std.mem.find(u8, mdn_query.packet, "_hue") != null);
    try std.testing.expect(std.mem.find(u8, mdn_query.packet, "_other") == null);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, mdn_query.packet[4..6], .big));

    const mdns_packet = try buildMdnsFixture(allocator, 60);
    defer allocator.free(mdns_packet);
    try mdns_backend.injectMdnsPacket("eth0", mdns_packet);
    mdns_engine.tickAt(2000);
    try std.testing.expectEqual(@as(usize, 1), mdns_engine.candidateCount());

    const ssdp_index = [_]d.MatchIndexEntry{
        .{ .service = "urn:hue:device:1", .driver_id = "hue", .driver_index = 0 },
        .{ .service = "urn:other:device:1", .driver_id = "other", .driver_index = 1 },
    };
    var ssdp_recorder = QueryRecorder{ .allocator = allocator };
    defer ssdp_recorder.deinit();
    var ssdp_backend = d.CodecBackend.init(allocator, .ssdp);
    defer ssdp_backend.deinit();
    ssdp_backend.setSender(&ssdp_recorder, QueryRecorder.send);
    const ssdp_backends = [_]d.Backend{ssdp_backend.asBackend()};
    var ssdp_engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .ssdp = &ssdp_index },
        .backends = &ssdp_backends,
    });
    defer ssdp_engine.deinit();
    _ = try ssdp_engine.startScan();
    try std.testing.expectEqual(@as(usize, 1), ssdp_recorder.packets.items.len);
    const search = try d.ssdp.parseMessage(ssdp_recorder.packets.items[0].packet, .{});
    try std.testing.expect(search == .request);
    try std.testing.expectEqualStrings("urn:hue:device:1", search.request.st);
    try std.testing.expectEqualStrings("eth0", ssdp_recorder.packets.items[0].interface);
}

test "production multicast backend sends declared queries, receives datagrams on loopback and closes" {
    const linux = std.os.linux;
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "lo" }};
    const services = [_][]const u8{"_hue._tcp.local."};
    const targets = [_][]const u8{"urn:hue:device:1"};
    const Capture = struct {
        kind: d.BackendKind,
        query: []const u8,
        reply: []const u8,
        got_query: bool = false,
        got_reply: bool = false,

        fn emit(ptr: *anyopaque, event: d.BackendEvent) h.DriverError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const packet = switch (event) {
                .mdns_packet => |p| if (self.kind == .builtin_mdns and std.mem.eql(u8, p.interface, "lo")) p.data else return error.InvalidResponse,
                .ssdp_message => |p| if (self.kind == .ssdp and std.mem.eql(u8, p.interface, "lo")) p.data else return error.InvalidResponse,
                else => return error.InvalidResponse,
            };
            if (std.mem.eql(u8, packet, self.query)) self.got_query = true;
            if (std.mem.eql(u8, packet, self.reply)) self.got_reply = true;
        }
    };
    const mdns_reply = try buildMdnsFixture(allocator, 60);
    defer allocator.free(mdns_reply);
    for ([_]d.BackendKind{ .builtin_mdns, .ssdp }) |kind| {
        var sockets = d.backend.SocketBackend.init(allocator, kind);
        const backend = sockets.asBackend();
        defer backend.stop();
        try backend.start(&.{ .interfaces = &interfaces, .mdns_services = &services, .ssdp_types = &targets });
        const query = if (kind == .builtin_mdns) try d.mdns.buildQuery(allocator, &services) else try d.ssdp.buildSearch(allocator, targets[0], 1);
        defer allocator.free(query);
        var capture = Capture{
            .kind = kind,
            .query = query,
            .reply = if (kind == .builtin_mdns) mdns_reply else "HTTP/1.1 200 OK\r\nST: urn:hue:device:1\r\nUSN: uuid:bridge\r\n\r\n",
        };
        const sink = d.BackendEventSink{ .ptr = &capture, .emit_fn = Capture.emit };
        try backend.poll(1, sink);
        try std.testing.expect(!capture.got_query and !capture.got_reply);
        try backend.refresh(&.{ .interfaces = &interfaces, .mdns_services = &services, .ssdp_types = &targets, .deadline_mono_ms = 10_000 });
        const fd = sockets.sockets[0].fd;
        // Multicast on lo rather than unicast to a shared DNS/SSDP port:
        // parallel listeners must each receive the fixture, not steal it.
        const group: [4]u8 = if (kind == .builtin_mdns) .{ 224, 0, 0, 251 } else .{ 239, 255, 255, 250 };
        const loopback = linux.sockaddr.in{
            .addr = @bitCast(group),
            .port = std.mem.nativeToBig(u16, if (kind == .builtin_mdns) 5353 else 1900),
        };
        try std.testing.expectEqual(capture.reply.len, linux.sendto(fd, capture.reply.ptr, capture.reply.len, 0, @ptrCast(&loopback), @sizeOf(linux.sockaddr.in)));
        var readable = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        for (0..4) |_| {
            if (linux.poll(&readable, readable.len, 100) != 1) break;
            try backend.poll(2, sink);
            if (capture.got_query and capture.got_reply) break;
        }
        try std.testing.expect(capture.got_query and capture.got_reply);
        backend.stop();
        var addr: linux.sockaddr = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr);
        try std.testing.expectEqual(linux.E.BADF, linux.errno(linux.getsockname(fd, &addr, &len)));
        try backend.poll(3, sink);
    }
}

test "invalid discovery interface fails closed and retries with backoff rather than every tick" {
    var sockets = d.backend.SocketBackend.init(std.testing.allocator, .builtin_mdns);
    var engine = d.Engine.init(std.testing.allocator, .{
        .now_mono_ms = 1,
        .interfaces = &.{.{ .name = "lo", .index = std.math.maxInt(u32) }},
        .enabled_integrations = &.{"hue"},
        .index = .{ .mdns = &.{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 }} },
        .backends = &.{sockets.asBackend()},
    });
    defer engine.deinit();
    engine.tickAt(1);
    engine.tickAt(51);
    try std.testing.expectEqual(@as(u64, 1), engine.stats.backend_errors);
    try std.testing.expectEqual(@as(usize, 0), sockets.count);
    engine.tickAt(30_001);
    try std.testing.expectEqual(@as(u64, 2), engine.stats.backend_errors);
}

test "system DNS-SD browser is preferred when the probe succeeds, with builtin fallback" {
    const allocator = std.testing.allocator;
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const mdns_index = [_]d.MatchIndexEntry{.{ .service = "_hue._tcp.local.", .driver_id = "hue", .driver_index = 0 }};
    const enabled = [_][]const u8{"hue"};

    var available = true;
    var system_backend = d.FakeBackend.init(allocator, .system_dnssd);
    defer system_backend.deinit();
    var builtin_backend = d.FakeBackend.init(allocator, .builtin_mdns);
    defer builtin_backend.deinit();
    const backends = [_]d.Backend{ system_backend.asBackend(), builtin_backend.asBackend() };
    var engine = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
        .backends = &backends,
        .system_dnssd_probe = .{ .context = &available, .available_fn = probeFn },
    });
    const first = try engine.startScan();
    try std.testing.expect(first == .started);
    try std.testing.expectEqual(@as(?d.BackendKind, .system_dnssd), engine.selectedMdnsBackend());
    engine.tickAt(1000);
    try std.testing.expectEqual(@as(usize, 1), system_backend.start_count);
    try std.testing.expectEqual(@as(usize, 0), builtin_backend.start_count);
    try std.testing.expectEqual(@as(usize, 1), system_backend.refresh_count);
    try std.testing.expectEqual(@as(usize, 0), builtin_backend.refresh_count);

    // One shared browser session is reused across subsequent scans.
    engine.tickAt(31_000);
    const second = try engine.startScan();
    try std.testing.expect(second == .started);
    try std.testing.expectEqual(@as(usize, 1), system_backend.start_count);
    try std.testing.expectEqual(@as(usize, 2), system_backend.refresh_count);
    engine.deinit();
    try std.testing.expectEqual(@as(usize, 1), system_backend.stop_count);

    // Probe failure falls back to the built-in mDNS codec path.
    available = false;
    var system2 = d.FakeBackend.init(allocator, .system_dnssd);
    defer system2.deinit();
    var builtin2 = d.FakeBackend.init(allocator, .builtin_mdns);
    defer builtin2.deinit();
    const backends2 = [_]d.Backend{ system2.asBackend(), builtin2.asBackend() };
    var fallback = d.Engine.init(allocator, .{
        .now_mono_ms = 1000,
        .interfaces = &interfaces,
        .enabled_integrations = &enabled,
        .index = .{ .mdns = &mdns_index },
        .backends = &backends2,
        .system_dnssd_probe = .{ .context = &available, .available_fn = probeFn },
    });
    defer fallback.deinit();
    _ = try fallback.startScan();
    try std.testing.expectEqual(@as(?d.BackendKind, .builtin_mdns), fallback.selectedMdnsBackend());
    fallback.tickAt(1000);
    try std.testing.expectEqual(@as(usize, 0), system2.start_count);
    try std.testing.expectEqual(@as(usize, 1), builtin2.start_count);
    try std.testing.expectEqual(@as(usize, 1), builtin2.refresh_count);
}
