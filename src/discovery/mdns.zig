//! Relay-free mDNS/DNS-SD wire codec.
//!
//! Parses raw DNS messages carrying PTR/SRV/TXT/A/AAAA records into bounded
//! service instances. Compression pointers are restricted to earlier offsets,
//! bounded in depth and never followed outside the packet. No rendering or
//! network access happens here.
const std = @import("std");
const normalize = @import("normalize.zig");

pub const Error = error{
    InvalidPacket,
    Truncated,
    BadName,
    BadPointer,
    CompressionDepthExceeded,
    TooManyRecords,
    PacketTooLarge,
    NameTooLong,
    InvalidRecordData,
    InvalidTxt,
    TooManyTxtEntries,
    OutOfMemory,
};

pub const ParseLimits = struct {
    max_depth: usize = 16,
    max_records: usize = 128,
    max_packet_bytes: usize = 9000,
    max_name_bytes: usize = normalize.max_name_bytes,
    max_questions: usize = 32,
    max_txt_entries: usize = 32,
    max_txt_bytes: usize = 1024,
    max_labels: usize = 64,
};

pub const Service = struct {
    service_type: []u8,
    instance_name: []u8,
    full_name: []u8,
    host: []u8,
    addresses: [][]u8,
    port: ?u16,
    attributes: []u8,
    ttl_ms: u64,
    goodbye: bool,

    pub fn deinit(self: *Service, allocator: std.mem.Allocator) void {
        allocator.free(self.service_type);
        allocator.free(self.instance_name);
        allocator.free(self.full_name);
        allocator.free(self.host);
        for (self.addresses) |address| allocator.free(address);
        allocator.free(self.addresses);
        allocator.free(self.attributes);
    }
};

pub const ParsedResponse = struct {
    services: []Service,

    pub fn deinit(self: *ParsedResponse, allocator: std.mem.Allocator) void {
        for (self.services) |*service| service.deinit(allocator);
        allocator.free(self.services);
        self.services = &.{};
    }
};

const ParsedName = struct {
    name: []u8,
    next_offset: usize,
};

fn readU16(packet: []const u8, offset: usize) Error!u16 {
    if (offset + 2 > packet.len) return error.Truncated;
    return std.mem.readInt(u16, packet[offset..][0..2], .big);
}

fn parseName(
    allocator: std.mem.Allocator,
    packet: []const u8,
    start: usize,
    limits: ParseLimits,
) Error!ParsedName {
    var buffer: [normalize.max_name_bytes]u8 = undefined;
    var len: usize = 0;
    var position = start;
    var next_offset: ?usize = null;
    var depth: usize = 0;
    var labels: usize = 0;

    while (true) {
        if (position >= packet.len) return error.Truncated;
        const first = packet[position];
        if ((first & 0xc0) == 0xc0) {
            if (position + 1 >= packet.len) return error.Truncated;
            const pointer = (@as(usize, first & 0x3f) << 8) | packet[position + 1];
            if (next_offset == null) next_offset = position + 2;
            if (pointer >= position or pointer >= packet.len) return error.BadPointer;
            depth += 1;
            if (depth > limits.max_depth) return error.CompressionDepthExceeded;
            position = pointer;
            continue;
        }
        if ((first & 0xc0) != 0) return error.BadName;
        if (first == 0) {
            if (next_offset == null) next_offset = position + 1;
            break;
        }
        position += 1;
        if (position + first > packet.len) return error.Truncated;
        labels += 1;
        if (labels > limits.max_labels) return error.BadName;
        if (len != 0) {
            if (len + 1 > limits.max_name_bytes) return error.NameTooLong;
            buffer[len] = '.';
            len += 1;
        }
        if (len + first > limits.max_name_bytes) return error.NameTooLong;
        for (packet[position .. position + first]) |c| {
            if (c < 0x20 or c == 0x7f or c == '.' or c == '\\') return error.BadName;
            buffer[len] = c;
            len += 1;
        }
        position += first;
    }
    if (len == 0) return error.BadName;
    if (len + 1 > limits.max_name_bytes) return error.NameTooLong;
    buffer[len] = '.';
    len += 1;
    if (!std.unicode.utf8ValidateSlice(buffer[0..len])) return error.BadName;
    const owned = allocator.dupe(u8, buffer[0..len]) catch return error.OutOfMemory;
    return .{ .name = owned, .next_offset = next_offset.? };
}

fn canonicalLowerName(allocator: std.mem.Allocator, raw: []const u8) Error![]u8 {
    var buffer: [normalize.max_name_bytes]u8 = undefined;
    const canonical = normalize.normalizeDnsNameInto(&buffer, raw) catch return error.BadName;
    return allocator.dupe(u8, canonical) catch return error.OutOfMemory;
}

fn firstLabel(raw_name: []const u8) []const u8 {
    const dot = std.mem.findScalar(u8, raw_name, '.') orelse raw_name.len;
    return raw_name[0..dot];
}

fn validateFullInstance(name: []const u8, expected_service: ?[]const u8) Error!void {
    const dot = std.mem.findScalar(u8, name, '.') orelse return error.InvalidRecordData;
    if (dot == 0) return error.InvalidRecordData;
    const service = name[dot + 1 ..];
    if (service.len == 0 or !normalize.isValidServiceType(service)) return error.InvalidRecordData;
    if (expected_service) |expected| {
        if (!std.mem.eql(u8, service, expected)) return error.InvalidRecordData;
    }
}

fn parseTxtAttributes(
    allocator: std.mem.Allocator,
    rdata: []const u8,
    limits: ParseLimits,
) Error![]u8 {
    if (rdata.len > limits.max_txt_bytes) return error.InvalidTxt;
    if (rdata.len == 0) return allocator.dupe(u8, "") catch return error.OutOfMemory;
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    var keys: std.ArrayList([]const u8) = .empty;
    defer keys.deinit(allocator);
    var position: usize = 0;
    var entries: usize = 0;
    while (position < rdata.len) {
        const length = rdata[position];
        position += 1;
        if (position + length > rdata.len) return error.InvalidTxt;
        const entry = rdata[position .. position + length];
        position += length;
        if (entry.len == 0) continue;
        entries += 1;
        if (entries > limits.max_txt_entries) return error.TooManyTxtEntries;
        if (!std.unicode.utf8ValidateSlice(entry)) return error.InvalidTxt;

        const eq = std.mem.findScalar(u8, entry, '=');
        const key = if (eq) |index| entry[0..index] else entry;
        const value = if (eq) |index| entry[index + 1 ..] else "";
        if (key.len == 0 or key.len > 64) return error.InvalidTxt;
        if (value.len > 256) return error.InvalidTxt;
        for (key) |c| {
            if (c <= 0x20 or c >= 0x7f or c == '=') return error.InvalidTxt;
        }
        for (entry) |c| {
            if (c < 0x20 or c == 0x7f) return error.InvalidTxt;
        }
        for (keys.items) |existing| {
            if (std.mem.eql(u8, existing, key)) return error.InvalidTxt;
        }
        keys.append(allocator, key) catch return error.OutOfMemory;

        if (output.items.len != 0) output.append(allocator, '\n') catch return error.OutOfMemory;
        output.appendSlice(allocator, key) catch return error.OutOfMemory;
        if (eq != null) {
            output.append(allocator, '=') catch return error.OutOfMemory;
            output.appendSlice(allocator, value) catch return error.OutOfMemory;
        }
    }
    return output.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

const RecordKind = enum { ptr, srv, txt, a, aaaa };

const RecordView = struct {
    owner: []u8,
    kind: RecordKind,
    ttl: u32,
    flush: bool,
    rdata_offset: usize,
    rdata_len: usize,
};

fn parseRecords(
    allocator: std.mem.Allocator,
    packet: []const u8,
    limits: ParseLimits,
) Error![]RecordView {
    if (packet.len < 12) return error.Truncated;
    if (packet.len > limits.max_packet_bytes) return error.PacketTooLarge;
    const flags = try readU16(packet, 2);
    if ((flags & 0x8000) == 0) return error.InvalidPacket;
    if (((flags >> 11) & 0x0f) != 0) return error.InvalidPacket;
    if ((flags & 0x000f) != 0) return error.InvalidPacket;
    const question_count = try readU16(packet, 4);
    const answer_count = try readU16(packet, 6);
    const authority_count = try readU16(packet, 8);
    const additional_count = try readU16(packet, 10);
    if (question_count > limits.max_questions) return error.TooManyRecords;
    const total: usize = @as(usize, answer_count) + authority_count + additional_count;
    if (total > limits.max_records) return error.TooManyRecords;

    var position: usize = 12;
    var question_index: usize = 0;
    while (question_index < question_count) : (question_index += 1) {
        const parsed = try parseName(allocator, packet, position, limits);
        allocator.free(parsed.name);
        position = parsed.next_offset;
        if (position + 4 > packet.len) return error.Truncated;
        position += 4;
    }

    var records: std.ArrayList(RecordView) = .empty;
    errdefer {
        for (records.items) |record| allocator.free(record.owner);
        records.deinit(allocator);
    }

    var record_index: usize = 0;
    while (record_index < total) : (record_index += 1) {
        const parsed = try parseName(allocator, packet, position, limits);
        var owner_consumed = false;
        defer if (!owner_consumed) allocator.free(parsed.name);
        position = parsed.next_offset;
        if (position + 10 > packet.len) return error.Truncated;
        const record_type = try readU16(packet, position);
        const class = try readU16(packet, position + 2);
        if ((class & 0x7fff) != 1) return error.InvalidRecordData;
        const ttl = std.mem.readInt(u32, packet[position + 4 ..][0..4], .big);
        const rdlength = try readU16(packet, position + 8);
        position += 10;
        if (position + rdlength > packet.len) return error.Truncated;
        const rdata_offset = position;
        position += rdlength;

        const kind: RecordKind = switch (record_type) {
            12 => .ptr,
            33 => .srv,
            16 => .txt,
            1 => .a,
            28 => .aaaa,
            else => continue,
        };

        const rdata = packet[rdata_offset .. rdata_offset + rdlength];
        switch (kind) {
            .srv => if (rdata.len < 7) return error.InvalidRecordData,
            .a => if (rdata.len != 4) return error.InvalidRecordData,
            .aaaa => if (rdata.len != 16) return error.InvalidRecordData,
            .ptr, .txt => {},
        }

        records.append(allocator, .{
            .owner = parsed.name,
            .kind = kind,
            .ttl = ttl,
            .flush = (class & 0x8000) != 0,
            .rdata_offset = rdata_offset,
            .rdata_len = rdlength,
        }) catch return error.OutOfMemory;
        owner_consumed = true;
    }
    return records.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn freeRecords(allocator: std.mem.Allocator, records: []RecordView) void {
    for (records) |record| allocator.free(record.owner);
    allocator.free(records);
}

const InstanceBuilder = struct {
    instance_name: []u8,
    /// Borrowed from the owning map key; freed by `JoinState.deinit`.
    full_name: []const u8,
    service_type: []u8,
    host: ?[]u8 = null,
    port: ?u16 = null,
    attributes: ?[]u8 = null,
    ptr_ttl_ms: ?u64 = null,
    srv_ttl_ms: ?u64 = null,
    txt_ttl_ms: ?u64 = null,
    min_ttl_ms: u64 = std.math.maxInt(u64),
    goodbye: bool = false,

    fn deinit(self: *InstanceBuilder, allocator: std.mem.Allocator) void {
        allocator.free(self.instance_name);
        allocator.free(self.service_type);
        if (self.host) |host| allocator.free(host);
        if (self.attributes) |attributes| allocator.free(attributes);
    }
};

const Address = struct {
    text: []u8,
    ttl_ms: u64,
    ipv6: bool,
    flush: bool,
};

const HostBuilder = struct {
    addresses: std.ArrayList(Address) = .empty,
    min_ttl_ms: u64 = std.math.maxInt(u64),
    goodbye: bool = false,

    fn deinit(self: *HostBuilder, allocator: std.mem.Allocator) void {
        for (self.addresses.items) |address| allocator.free(address.text);
        self.addresses.deinit(allocator);
    }
};

const JoinState = struct {
    allocator: std.mem.Allocator,
    packet: []const u8,
    limits: ParseLimits,
    instances: std.StringArrayHashMapUnmanaged(InstanceBuilder) = .empty,
    hosts: std.StringArrayHashMapUnmanaged(HostBuilder) = .empty,

    fn deinit(self: *JoinState) void {
        var instance_iterator = self.instances.iterator();
        while (instance_iterator.next()) |entry| entry.value_ptr.deinit(self.allocator);
        for (self.instances.keys()) |key| self.allocator.free(key);
        self.instances.deinit(self.allocator);

        var host_iterator = self.hosts.iterator();
        while (host_iterator.next()) |entry| entry.value_ptr.deinit(self.allocator);
        for (self.hosts.keys()) |key| self.allocator.free(key);
        self.hosts.deinit(self.allocator);
    }

    fn updateInstance(
        self: *JoinState,
        full_name_lower: []const u8,
        raw_instance_label: []const u8,
        service_type_lower: []const u8,
        ttl_ms: u64,
    ) Error!*InstanceBuilder {
        if (self.instances.getPtr(full_name_lower)) |existing| {
            if (ttl_ms < existing.min_ttl_ms) existing.min_ttl_ms = ttl_ms;
            if (ttl_ms == 0) existing.goodbye = true;
            return existing;
        }
        const owned_full = self.allocator.dupe(u8, full_name_lower) catch return error.OutOfMemory;
        errdefer self.allocator.free(owned_full);
        const owned_instance = self.allocator.dupe(u8, raw_instance_label) catch return error.OutOfMemory;
        errdefer self.allocator.free(owned_instance);
        const owned_service = self.allocator.dupe(u8, service_type_lower) catch return error.OutOfMemory;
        errdefer self.allocator.free(owned_service);
        self.instances.put(self.allocator, owned_full, .{
            .instance_name = owned_instance,
            .full_name = owned_full,
            .service_type = owned_service,
            .min_ttl_ms = ttl_ms,
            .goodbye = ttl_ms == 0,
        }) catch return error.OutOfMemory;
        return self.instances.getPtr(owned_full).?;
    }

    fn addHostAddress(self: *JoinState, owner_lower: []const u8, address: Address) Error!void {
        errdefer self.allocator.free(address.text);
        const host = self.hosts.getPtr(owner_lower) orelse blk: {
            const key = try self.allocator.dupe(u8, owner_lower);
            errdefer self.allocator.free(key);
            try self.hosts.put(self.allocator, key, .{});
            break :blk self.hosts.getPtr(key).?;
        };
        host.min_ttl_ms = @min(host.min_ttl_ms, address.ttl_ms);
        if (address.ttl_ms == 0) host.goodbye = true;
        for (host.addresses.items) |*existing| {
            if (!std.mem.eql(u8, existing.text, address.text)) continue;
            existing.ttl_ms = @min(existing.ttl_ms, address.ttl_ms);
            existing.flush = existing.flush or address.flush;
            self.allocator.free(address.text);
            return;
        }
        try host.addresses.append(self.allocator, address);
    }
};

fn parsePtrRecord(state: *JoinState, record: RecordView) Error!void {
    var owner_buffer: [normalize.max_name_bytes]u8 = undefined;
    const owner = normalize.normalizeDnsNameInto(&owner_buffer, record.owner) catch return error.BadName;
    if (!normalize.isValidServiceType(owner)) return error.InvalidRecordData;
    if (std.mem.startsWith(u8, owner, "_services._dns-sd._udp.")) return;

    const target = try parseName(state.allocator, state.packet, record.rdata_offset, state.limits);
    defer state.allocator.free(target.name);
    if (target.next_offset != record.rdata_offset + record.rdata_len) return error.InvalidRecordData;
    const full_name = try canonicalLowerName(state.allocator, target.name);
    defer state.allocator.free(full_name);
    try validateFullInstance(full_name, owner);
    const ttl_ms = @as(u64, record.ttl) * 1000;
    const instance = try state.updateInstance(full_name, firstLabel(target.name), owner, ttl_ms);
    instance.ptr_ttl_ms = @min(instance.ptr_ttl_ms orelse ttl_ms, ttl_ms);
}

fn parseSrvRecord(state: *JoinState, record: RecordView) Error!void {
    const full_name = try canonicalLowerName(state.allocator, record.owner);
    defer state.allocator.free(full_name);
    try validateFullInstance(full_name, null);
    const dot = std.mem.findScalar(u8, full_name, '.').?;
    const service = full_name[dot + 1 ..];
    const ttl_ms = @as(u64, record.ttl) * 1000;
    const instance = try state.updateInstance(full_name, firstLabel(record.owner), service, ttl_ms);
    if (instance.srv_ttl_ms != null) return error.InvalidRecordData;
    instance.srv_ttl_ms = ttl_ms;

    const port = std.mem.readInt(u16, state.packet[record.rdata_offset + 4 ..][0..2], .big);
    const target = try parseName(state.allocator, state.packet, record.rdata_offset + 6, state.limits);
    defer state.allocator.free(target.name);
    if (target.next_offset != record.rdata_offset + record.rdata_len) return error.InvalidRecordData;
    const host = try canonicalLowerName(state.allocator, target.name);
    if (instance.host != null) {
        state.allocator.free(host);
        return error.InvalidRecordData;
    }
    instance.host = host;
    instance.port = port;
}

fn parseTxtRecord(state: *JoinState, record: RecordView) Error!void {
    const full_name = try canonicalLowerName(state.allocator, record.owner);
    defer state.allocator.free(full_name);
    try validateFullInstance(full_name, null);
    const dot = std.mem.findScalar(u8, full_name, '.').?;
    const service = full_name[dot + 1 ..];
    const ttl_ms = @as(u64, record.ttl) * 1000;
    const instance = try state.updateInstance(full_name, firstLabel(record.owner), service, ttl_ms);
    if (instance.txt_ttl_ms != null) return error.InvalidRecordData;
    const rdata = state.packet[record.rdata_offset .. record.rdata_offset + record.rdata_len];
    const attributes = try parseTxtAttributes(state.allocator, rdata, state.limits);
    instance.txt_ttl_ms = ttl_ms;
    instance.attributes = attributes;
}

fn parseAddressRecord(state: *JoinState, record: RecordView) Error!void {
    const owner = try canonicalLowerName(state.allocator, record.owner);
    defer state.allocator.free(owner);
    const ttl_ms = @as(u64, record.ttl) * 1000;
    const rdata = state.packet[record.rdata_offset .. record.rdata_offset + record.rdata_len];
    const address = switch (record.kind) {
        .a => blk: {
            var bytes: [4]u8 = undefined;
            @memcpy(&bytes, rdata[0..4]);
            break :blk normalize.formatIpv4Bytes(state.allocator, bytes) catch |err| return mapNormalizeError(err);
        },
        .aaaa => blk: {
            var bytes: [16]u8 = undefined;
            @memcpy(&bytes, rdata[0..16]);
            break :blk normalize.formatIpv6Bytes(state.allocator, bytes, null) catch |err| return mapNormalizeError(err);
        },
        else => unreachable,
    };
    try state.addHostAddress(owner, .{
        .text = address,
        .ttl_ms = ttl_ms,
        .ipv6 = record.kind == .aaaa,
        .flush = record.flush,
    });
}

fn mapNormalizeError(err: normalize.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidRecordData,
    };
}

fn buildService(
    allocator: std.mem.Allocator,
    builder: *const InstanceBuilder,
    hosts: *std.StringArrayHashMapUnmanaged(HostBuilder),
) Error!Service {
    var min_ttl = builder.min_ttl_ms;
    var goodbye = builder.goodbye;
    var addresses: std.ArrayList([]u8) = .empty;
    errdefer {
        for (addresses.items) |address| allocator.free(address);
        addresses.deinit(allocator);
    }

    if (builder.host) |host_name| {
        if (hosts.get(host_name)) |host_builder| {
            if (host_builder.min_ttl_ms < min_ttl) min_ttl = host_builder.min_ttl_ms;
            if (host_builder.goodbye) goodbye = true;
            for (host_builder.addresses.items) |addr| {
                const copy = allocator.dupe(u8, addr.text) catch return error.OutOfMemory;
                addresses.append(allocator, copy) catch {
                    allocator.free(copy);
                    return error.OutOfMemory;
                };
            }
        }
    }
    const address_slice = addresses.toOwnedSlice(allocator) catch return error.OutOfMemory;
    errdefer {
        for (address_slice) |address| allocator.free(address);
        allocator.free(address_slice);
    }
    stringSort(address_slice);

    const service_type = allocator.dupe(u8, builder.service_type) catch return error.OutOfMemory;
    errdefer allocator.free(service_type);
    const instance_name = allocator.dupe(u8, builder.instance_name) catch return error.OutOfMemory;
    errdefer allocator.free(instance_name);
    const full_name = allocator.dupe(u8, builder.full_name) catch return error.OutOfMemory;
    errdefer allocator.free(full_name);
    const host = allocator.dupe(u8, builder.host orelse "") catch return error.OutOfMemory;
    errdefer allocator.free(host);
    const attributes = if (builder.attributes) |attrs|
        allocator.dupe(u8, attrs) catch return error.OutOfMemory
    else
        allocator.dupe(u8, "") catch return error.OutOfMemory;
    errdefer allocator.free(attributes);

    return .{
        .service_type = service_type,
        .instance_name = instance_name,
        .full_name = full_name,
        .host = host,
        .addresses = address_slice,
        .port = builder.port,
        .attributes = attributes,
        .ttl_ms = if (min_ttl == std.math.maxInt(u64)) 0 else min_ttl,
        .goodbye = goodbye or min_ttl == 0,
    };
}

fn parsePacket(allocator: std.mem.Allocator, packet: []const u8, limits: ParseLimits) Error!JoinState {
    const records = try parseRecords(allocator, packet, limits);
    defer freeRecords(allocator, records);

    var state = JoinState{
        .allocator = allocator,
        .packet = packet,
        .limits = limits,
    };
    errdefer state.deinit();

    for (records) |record| {
        switch (record.kind) {
            .ptr => try parsePtrRecord(&state, record),
            .srv => try parseSrvRecord(&state, record),
            .txt => try parseTxtRecord(&state, record),
            .a, .aaaa => try parseAddressRecord(&state, record),
        }
    }
    return state;
}

pub fn parseResponse(
    allocator: std.mem.Allocator,
    packet: []const u8,
    limits: ParseLimits,
) Error!ParsedResponse {
    var state = try parsePacket(allocator, packet, limits);
    defer state.deinit();

    var services: std.ArrayList(Service) = .empty;
    errdefer {
        for (services.items) |*service| service.deinit(allocator);
        services.deinit(allocator);
    }
    var iterator = state.instances.iterator();
    while (iterator.next()) |entry| {
        const service = try buildService(allocator, entry.value_ptr, &state.hosts);
        services.append(allocator, service) catch {
            var mutable = service;
            mutable.deinit(allocator);
            return error.OutOfMemory;
        };
    }

    const owned_services = services.toOwnedSlice(allocator) catch return error.OutOfMemory;
    std.mem.sort(Service, owned_services, {}, serviceLess);
    return .{ .services = owned_services };
}

/// One cache per selected interface. Names are canonical DNS keys; record
/// deadlines are absolute so refreshing one RR never extends a different RR.
pub const Cache = struct {
    instances: std.StringArrayHashMapUnmanaged(Instance) = .empty,
    hosts: std.StringArrayHashMapUnmanaged(Host) = .empty,
    next_expiry: u64 = std.math.maxInt(u64),

    const Instance = struct {
        host: ?[]u8 = null,
        port: ?u16 = null,
        attributes: ?[]u8 = null,
        ptr: ?u64 = null,
        srv: ?u64 = null,
        txt: ?u64 = null,
        changed: bool = false,

        fn deadline(self: *const Instance) u64 {
            const never = std.math.maxInt(u64);
            return @min(self.ptr orelse never, self.srv orelse never, self.txt orelse never);
        }

        fn deinit(self: *Instance, allocator: std.mem.Allocator) void {
            if (self.host) |host| allocator.free(host);
            if (self.attributes) |attributes| allocator.free(attributes);
        }
    };

    const Host = struct {
        records: [normalize.max_addresses]struct { text: []u8, expiry: u64, ipv6: bool } = undefined,
        count: usize = 0,
        changed: bool = false,

        fn remove(self: *Host, allocator: std.mem.Allocator, index: usize) void {
            allocator.free(self.records[index].text);
            self.count -= 1;
            if (index != self.count) self.records[index] = self.records[self.count];
        }

        fn deinit(self: *Host, allocator: std.mem.Allocator) void {
            for (self.records[0..self.count]) |record| allocator.free(record.text);
        }

        fn replaced(address: []const u8, ipv6: bool, incoming: []const Address) bool {
            for (incoming) |record| {
                if (record.ipv6 != ipv6) continue;
                if (record.flush or std.mem.eql(u8, address, record.text)) return true;
            }
            return false;
        }
    };

    pub fn deinit(self: *Cache, allocator: std.mem.Allocator) void {
        inline for (.{ &self.instances, &self.hosts }) |map| {
            for (map.keys(), map.values()) |key, *value| {
                allocator.free(key);
                value.deinit(allocator);
            }
            map.deinit(allocator);
        }
    }

    fn removeAt(allocator: std.mem.Allocator, map: anytype, index: usize) void {
        const key = map.keys()[index];
        map.values()[index].deinit(allocator);
        map.swapRemoveAt(index);
        allocator.free(key);
    }

    pub fn forget(self: *Cache, allocator: std.mem.Allocator, service: []const u8, instance: []const u8) void {
        var buffer: [normalize.max_name_bytes]u8 = undefined;
        const full = std.fmt.bufPrint(&buffer, "{s}{s}", .{ instance, service }) catch return;
        if (self.instances.getIndex(full)) |index| removeAt(allocator, &self.instances, index);
    }

    pub fn expire(self: *Cache, allocator: std.mem.Allocator, now: u64) void {
        if (now < self.next_expiry) return;
        self.next_expiry = std.math.maxInt(u64);
        var i = self.instances.count();
        while (i != 0) {
            i -= 1;
            const item = &self.instances.values()[i];
            if (item.ptr != null and item.ptr.? <= now) item.ptr = null;
            if (item.srv != null and item.srv.? <= now) {
                allocator.free(item.host.?);
                item.host = null;
                item.port = null;
                item.srv = null;
            }
            if (item.txt != null and item.txt.? <= now) {
                allocator.free(item.attributes.?);
                item.attributes = null;
                item.txt = null;
            }
            if (item.ptr == null and item.srv == null and item.txt == null) {
                removeAt(allocator, &self.instances, i);
            } else self.next_expiry = @min(self.next_expiry, item.deadline());
        }
        i = self.hosts.count();
        while (i != 0) {
            i -= 1;
            const host = &self.hosts.values()[i];
            var j = host.count;
            while (j != 0) {
                j -= 1;
                const expiry = host.records[j].expiry;
                if (expiry <= now) {
                    host.remove(allocator, j);
                } else self.next_expiry = @min(self.next_expiry, expiry);
            }
            if (host.count == 0) removeAt(allocator, &self.hosts, i);
        }
    }

    fn insert(allocator: std.mem.Allocator, map: anytype, name: []const u8) Error!void {
        if (map.contains(name)) return;
        const key = try allocator.dupe(u8, name);
        errdefer allocator.free(key);
        try map.put(allocator, key, .{});
    }

    pub fn ingest(
        self: *Cache,
        allocator: std.mem.Allocator,
        packet: []const u8,
        limits: ParseLimits,
        now: u64,
        max_ttl_ms: u64,
        capacity: usize,
    ) Error!void {
        // Validate the whole datagram and resulting cache sizes before taking
        // ownership of any fields. The packet itself is never retained.
        var parsed = try parsePacket(allocator, packet, limits);
        defer parsed.deinit();
        self.expire(allocator, now);
        inline for (.{ &self.instances, &self.hosts }, .{ &parsed.instances, &parsed.hosts }) |cache, incoming| {
            var size = cache.count();
            for (incoming.keys()) |key| {
                if (!cache.contains(key)) size += 1;
            }
            if (size > capacity) return error.TooManyRecords;
        }
        for (parsed.hosts.keys(), parsed.hosts.values()) |key, *incoming| {
            var count: usize = 0;
            if (self.hosts.getPtr(key)) |host| {
                for (host.records[0..host.count]) |record| {
                    if (!Host.replaced(record.text, record.ipv6, incoming.addresses.items)) count += 1;
                }
            }
            for (incoming.addresses.items) |record| {
                if (record.ttl_ms != 0) count += 1;
            }
            if (count > normalize.max_addresses) return error.TooManyRecords;
        }

        for (self.instances.values()) |*item| item.changed = false;
        for (self.hosts.values()) |*host| host.changed = false;
        for (parsed.instances.keys(), parsed.instances.values()) |key, *incoming| {
            try insert(allocator, &self.instances, key);
            const item = self.instances.getPtr(key).?;
            item.changed = true;
            if (incoming.ptr_ttl_ms) |ttl| item.ptr = now +| @min(ttl, max_ttl_ms);
            if (incoming.srv_ttl_ms) |ttl| {
                if (item.host) |old| allocator.free(old);
                item.host = incoming.host;
                incoming.host = null;
                item.port = incoming.port;
                item.srv = now +| @min(ttl, max_ttl_ms);
            }
            if (incoming.txt_ttl_ms) |ttl| {
                if (item.attributes) |old| allocator.free(old);
                item.attributes = incoming.attributes;
                incoming.attributes = null;
                item.txt = now +| @min(ttl, max_ttl_ms);
            }
            self.next_expiry = @min(self.next_expiry, item.deadline());
        }
        for (parsed.hosts.keys(), parsed.hosts.values()) |key, *incoming| {
            try insert(allocator, &self.hosts, key);
            const host = self.hosts.getPtr(key).?;
            var i = host.count;
            while (i != 0) {
                i -= 1;
                const old = host.records[i];
                if (Host.replaced(old.text, old.ipv6, incoming.addresses.items)) {
                    host.remove(allocator, i);
                    host.changed = true;
                }
            }
            for (incoming.addresses.items) |*record| {
                if (record.ttl_ms == 0) continue;
                const expiry = now +| @min(record.ttl_ms, max_ttl_ms);
                host.records[host.count] = .{ .text = record.text, .expiry = expiry, .ipv6 = record.ipv6 };
                record.text = &.{};
                host.count += 1;
                host.changed = true;
                self.next_expiry = @min(self.next_expiry, expiry);
            }
            if (host.count == 0) self.next_expiry = now;
        }
    }

    pub const Update = struct {
        service_type: []const u8,
        instance_name: []const u8,
        addresses: []const []const u8,
        port: ?u16,
        attributes: []const u8,
        expires_mono_ms: u64,
    };

    /// Iterate backwards so a withdrawn publication can be removed in place.
    pub fn next(self: *const Cache, cursor: *usize, addresses: *[normalize.max_addresses][]const u8) ?Update {
        while (cursor.* != 0) {
            cursor.* -= 1;
            const item = &self.instances.values()[cursor.*];
            const host = if (item.host) |name| self.hosts.getPtr(name) else null;
            if (!item.changed and (host == null or !host.?.changed)) continue;
            const full = self.instances.keys()[cursor.*];
            const label = firstLabel(full);
            var expiry = item.deadline();
            var count: usize = 0;
            if (host) |resolved| {
                if (resolved.changed and resolved.count == 0) expiry = 0;
                for (resolved.records[0..resolved.count]) |record| {
                    addresses[count] = record.text;
                    count += 1;
                    expiry = @min(expiry, record.expiry);
                }
            }
            return .{
                .service_type = full[label.len + 1 ..],
                .instance_name = label,
                .addresses = addresses[0..count],
                .port = item.port,
                .attributes = item.attributes orelse "",
                .expires_mono_ms = expiry,
            };
        }
        return null;
    }
};

fn stringLess(_: void, a: []u8, b: []u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

pub fn stringSort(items: [][]u8) void {
    std.mem.sort([]u8, items, {}, stringLess);
}

fn serviceLess(_: void, a: Service, b: Service) bool {
    const service_order = std.mem.order(u8, a.service_type, b.service_type);
    if (service_order != .eq) return service_order == .lt;
    return std.mem.order(u8, a.instance_name, b.instance_name) == .lt;
}

/// Build an mDNS query asking PTR (QU bit) for each declared service type.
pub fn buildQuery(
    allocator: std.mem.Allocator,
    service_types: []const []const u8,
) (Error || normalize.Error)![]u8 {
    if (service_types.len == 0 or service_types.len > 64) return error.InvalidRecordData;
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(allocator);
    // Header: id 0, flags 0, QDCOUNT, others 0.
    const qd: u16 = @intCast(service_types.len);
    var header: [12]u8 = @splat(0);
    std.mem.writeInt(u16, header[4..6], qd, .big);
    packet.appendSlice(allocator, &header) catch return error.OutOfMemory;

    for (service_types) |service_type| {
        var buffer: [normalize.max_name_bytes]u8 = undefined;
        const canonical = normalize.normalizeDnsNameInto(&buffer, service_type) catch return error.BadName;
        if (!normalize.isValidServiceType(canonical)) return error.InvalidRecordData;
        var position: usize = 0;
        while (position < canonical.len) {
            if (canonical[position] == '.') {
                position += 1;
                continue;
            }
            const next_dot = std.mem.findScalarPos(u8, canonical, position, '.') orelse return error.BadName;
            const label = canonical[position..next_dot];
            if (label.len > 63) return error.NameTooLong;
            packet.append(allocator, @intCast(label.len)) catch return error.OutOfMemory;
            packet.appendSlice(allocator, label) catch return error.OutOfMemory;
            position = next_dot;
        }
        packet.append(allocator, 0) catch return error.OutOfMemory;
        // QTYPE PTR (12), QCLASS IN | QU (0x8001).
        packet.appendSlice(allocator, &[_]u8{ 0, 12, 0x80, 0x01 }) catch return error.OutOfMemory;
        if (packet.items.len > 9000) return error.PacketTooLarge;
    }
    return packet.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

test "mDNS query builder bounds" {
    const allocator = std.testing.allocator;
    const query = try buildQuery(allocator, &.{"_hue._tcp.local."});
    defer allocator.free(query);
    try std.testing.expect(query.len > 12);
    try std.testing.expect(std.mem.find(u8, query, "_hue") != null);
    try std.testing.expectError(error.InvalidRecordData, buildQuery(allocator, &.{}));
}
