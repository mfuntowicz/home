//! Pure BLE/BlueZ D-Bus wire codec and normalization primitives.
//!
//! This module implements a deliberately small, strict D-Bus subset over the
//! system bus: little-endian messages with bounded sizes, validated signatures,
//! object paths, UTF-8 strings and zero padding. It also canonicalizes
//! Bluetooth UUIDs and addresses. No I/O happens here.
const std = @import("std");
const h = @import("home");

pub const max_message_bytes_default: usize = 512 * 1024;
pub const max_signature_bytes: usize = 255;
pub const max_nesting_depth: usize = 32;

pub const Error = error{
    InvalidMessage,
    InvalidHeader,
    InvalidSignature,
    InvalidObjectPath,
    InvalidString,
    InvalidValue,
    Truncated,
    TrailingBytes,
    MessageTooLarge,
    TooDeep,
    OutOfMemory,
};

pub const MessageType = enum(u8) {
    method_call = 1,
    method_return = 2,
    @"error" = 3,
    signal = 4,
};

pub const HeaderField = struct {
    pub const path: u8 = 1;
    pub const interface: u8 = 2;
    pub const member: u8 = 3;
    pub const error_name: u8 = 4;
    pub const reply_serial: u8 = 5;
    pub const destination: u8 = 6;
    pub const sender: u8 = 7;
    pub const signature: u8 = 8;
    pub const unix_fds: u8 = 9;
};

pub const HeaderSpec = struct {
    path: ?[]const u8 = null,
    interface: ?[]const u8 = null,
    member: ?[]const u8 = null,
    error_name: ?[]const u8 = null,
    reply_serial: ?u32 = null,
    destination: ?[]const u8 = null,
    sender: ?[]const u8 = null,
    signature: ?[]const u8 = null,
};

pub const HeaderFields = struct {
    path: ?[]const u8 = null,
    interface: ?[]const u8 = null,
    member: ?[]const u8 = null,
    error_name: ?[]const u8 = null,
    reply_serial: ?u32 = null,
    destination: ?[]const u8 = null,
    sender: ?[]const u8 = null,
    signature: ?[]const u8 = null,
};

pub const Message = struct {
    msg_type: MessageType,
    flags: u8,
    serial: u32,
    header: HeaderFields,
    body: []const u8,
    raw: []const u8,

    pub fn bodySignature(self: Message) []const u8 {
        return self.header.signature orelse "";
    }
};

// ---------------------------------------------------------------------------
// UUIDs and BLE addresses
// ---------------------------------------------------------------------------

pub const base_uuid_tail = [12]u8{ 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb };

pub fn uuidFromU16(short: u16) [16]u8 {
    var uuid = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    uuid[2] = @intCast((short >> 8) & 0xff);
    uuid[3] = @intCast(short & 0xff);
    @memcpy(uuid[4..16], &base_uuid_tail);
    return uuid;
}

pub fn uuidFromU32(short: u32) [16]u8 {
    var uuid = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    uuid[0] = @intCast((short >> 24) & 0xff);
    uuid[1] = @intCast((short >> 16) & 0xff);
    uuid[2] = @intCast((short >> 8) & 0xff);
    uuid[3] = @intCast(short & 0xff);
    @memcpy(uuid[4..16], &base_uuid_tail);
    return uuid;
}

pub const battery_service_uuid: [16]u8 = .{ 0x00, 0x00, 0x18, 0x0f, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb };
pub const battery_level_uuid: [16]u8 = .{ 0x00, 0x00, 0x2a, 0x19, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb };

fn hexNibble(character: u8) ?u8 {
    return switch (character) {
        '0'...'9' => character - '0',
        'a'...'f' => character - 'a' + 10,
        'A'...'F' => character - 'A' + 10,
        else => null,
    };
}

fn hexByte(high: u8, low: u8) ?u8 {
    const hi = hexNibble(high) orelse return null;
    const lo = hexNibble(low) orelse return null;
    return (hi << 4) | lo;
}

/// Parse a canonical 128-bit UUID string, or the standard 16/32-bit short
/// forms expanded through the Bluetooth base UUID. Network byte order.
pub fn parseUuid(text: []const u8) ?[16]u8 {
    if (text.len == 36) {
        var uuid: [16]u8 = undefined;
        var out_index: usize = 0;
        var in_index: usize = 0;
        while (in_index < text.len) {
            if (out_index == 4 or out_index == 6 or out_index == 8 or out_index == 10) {
                if (text[in_index] != '-') return null;
                in_index += 1;
                if (in_index >= text.len) return null;
            }
            if (in_index + 1 >= text.len) return null;
            uuid[out_index] = hexByte(text[in_index], text[in_index + 1]) orelse return null;
            out_index += 1;
            in_index += 2;
        }
        if (out_index != 16 or in_index != text.len) return null;
        return uuid;
    }
    if (text.len == 4) {
        const value = parseHexU16(text) orelse return null;
        return uuidFromU16(value);
    }
    if (text.len == 8) {
        const value = parseHexU32(text) orelse return null;
        return uuidFromU32(value);
    }
    return null;
}

pub fn parseHexU16(text: []const u8) ?u16 {
    if (text.len != 4) return null;
    var value: u16 = 0;
    for (text) |character| {
        const nibble = hexNibble(character) orelse return null;
        value = (value << 4) | nibble;
    }
    return value;
}

pub fn parseHexU32(text: []const u8) ?u32 {
    if (text.len != 8) return null;
    var value: u32 = 0;
    for (text) |character| {
        const nibble = hexNibble(character) orelse return null;
        value = (value << 4) | nibble;
    }
    return value;
}

pub fn formatUuid(uuid: [16]u8, out: *[36]u8) []const u8 {
    const alphabet = "0123456789abcdef";
    var out_index: usize = 0;
    for (uuid, 0..) |byte, index| {
        if (index == 4 or index == 6 or index == 8 or index == 10) {
            out[out_index] = '-';
            out_index += 1;
        }
        out[out_index] = alphabet[byte >> 4];
        out[out_index + 1] = alphabet[byte & 0x0f];
        out_index += 2;
    }
    return out[0..36];
}

pub fn uuidEql(a: [16]u8, b: [16]u8) bool {
    return std.mem.eql(u8, &a, &b);
}

/// Validate and canonicalize a Bluetooth device address (`XX:XX:XX:XX:XX:XX`,
/// upper-case colon separated). Rejects multicast/all-zero addresses.
pub fn parseAddress(text: []const u8) ?[17]u8 {
    if (text.len != 17) return null;
    var out: [17]u8 = undefined;
    const alphabet = "0123456789ABCDEF";
    var all_zero = true;
    var index: usize = 0;
    while (index < 17) : (index += 1) {
        if (index % 3 == 2) {
            if (text[index] != ':') return null;
            out[index] = ':';
            continue;
        }
        const nibble = hexNibble(text[index]) orelse return null;
        if (nibble != 0) all_zero = false;
        out[index] = alphabet[nibble];
    }
    if (all_zero) return null;
    return out;
}

pub fn parseAddressType(text: []const u8) h.BleAddressType {
    if (std.mem.eql(u8, text, "public")) return .public;
    if (std.mem.eql(u8, text, "random")) return .random;
    return .unknown;
}

// ---------------------------------------------------------------------------
// Signature validation and alignment
// ---------------------------------------------------------------------------

const SigParser = struct {
    text: []const u8,
    index: usize = 0,
    depth: usize = 0,

    fn parseComplete(self: *SigParser, allow_dict: bool) Error!void {
        if (self.depth >= max_nesting_depth) return error.TooDeep;
        if (self.index >= self.text.len) return error.InvalidSignature;
        const tag = self.text[self.index];
        self.index += 1;
        switch (tag) {
            'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 's', 'o', 'g', 'h' => return,
            'v' => return,
            'a' => {
                if (self.index >= self.text.len) return error.InvalidSignature;
                if (self.text[self.index] == '{') {
                    self.index += 1;
                    self.depth += 1;
                    defer self.depth -= 1;
                    if (self.index >= self.text.len) return error.InvalidSignature;
                    const key = self.text[self.index];
                    switch (key) {
                        'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 's', 'o', 'g', 'h' => self.index += 1,
                        else => return error.InvalidSignature,
                    }
                    try self.parseComplete(false);
                    if (self.index >= self.text.len or self.text[self.index] != '}') return error.InvalidSignature;
                    self.index += 1;
                    return;
                }
                try self.parseComplete(false);
                return;
            },
            '(' => {
                self.depth += 1;
                defer self.depth -= 1;
                var fields: usize = 0;
                while (true) {
                    if (self.index >= self.text.len) return error.InvalidSignature;
                    if (self.text[self.index] == ')') {
                        if (fields == 0) return error.InvalidSignature;
                        self.index += 1;
                        return;
                    }
                    try self.parseComplete(false);
                    fields += 1;
                }
            },
            '{' => {
                if (!allow_dict) return error.InvalidSignature;
                self.depth += 1;
                defer self.depth -= 1;
                if (self.index >= self.text.len) return error.InvalidSignature;
                const key = self.text[self.index];
                switch (key) {
                    'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 's', 'o', 'g', 'h' => self.index += 1,
                    else => return error.InvalidSignature,
                }
                try self.parseComplete(false);
                if (self.index >= self.text.len or self.text[self.index] != '}') return error.InvalidSignature;
                self.index += 1;
                return;
            },
            else => return error.InvalidSignature,
        }
    }
};

fn validateOneComplete(text: []const u8) Error!usize {
    var parser = SigParser{ .text = text };
    try parser.parseComplete(true);
    return parser.index;
}

pub fn validateSignature(signature: []const u8) Error!void {
    if (signature.len > max_signature_bytes) return error.InvalidSignature;
    var index: usize = 0;
    while (index < signature.len) {
        var parser = SigParser{ .text = signature, .index = index };
        try parser.parseComplete(false);
        index = parser.index;
    }
}

pub fn validateSingleCompleteType(signature: []const u8) Error!void {
    if (signature.len == 0 or signature.len > max_signature_bytes) return error.InvalidSignature;
    var parser = SigParser{ .text = signature };
    try parser.parseComplete(false);
    if (parser.index != signature.len) return error.InvalidSignature;
}

/// Alignment of the complete type at the start of `signature` (for a variant).
fn typeAlignmentAt(signature: []const u8, start: usize) Error!usize {
    if (start >= signature.len) return error.InvalidSignature;
    return switch (signature[start]) {
        'y', 'g', 'v' => 1,
        'n', 'q' => 2,
        'b', 'i', 'u', 's', 'o', 'a', 'h' => 4,
        'x', 't', 'd', '(' => 8,
        '{' => 8,
        else => error.InvalidSignature,
    };
}

pub fn validateObjectPath(path: []const u8) Error!void {
    if (path.len == 0 or path.len > 1024) return error.InvalidObjectPath;
    if (path[0] != '/') return error.InvalidObjectPath;
    if (path.len == 1) return;
    if (path[path.len - 1] == '/') return error.InvalidObjectPath;
    var previous_slash = false;
    for (path) |character| {
        if (character == '/') {
            if (previous_slash) return error.InvalidObjectPath;
            previous_slash = true;
            continue;
        }
        previous_slash = false;
        const valid = (character >= 'A' and character <= 'Z') or
            (character >= 'a' and character <= 'z') or
            (character >= '0' and character <= '9') or
            character == '_';
        if (!valid) return error.InvalidObjectPath;
    }
}

pub fn validateUtf8String(text: []const u8) Error!void {
    if (std.mem.indexOfScalar(u8, text, 0) != null) return error.InvalidString;
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidString;
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

pub const ArrayStart = struct {
    len_pos: usize,
    content_start: usize,
};

pub const BufWriter = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayListUnmanaged(u8) = .empty,
    max_bytes: usize,

    pub fn init(allocator: std.mem.Allocator, max_bytes: usize) BufWriter {
        return .{ .allocator = allocator, .max_bytes = max_bytes };
    }

    pub fn deinit(self: *BufWriter) void {
        self.buf.deinit(self.allocator);
        self.buf = .empty;
    }

    pub fn byteLength(self: *const BufWriter) usize {
        return self.buf.items.len;
    }

    pub fn items(self: *const BufWriter) []const u8 {
        return self.buf.items;
    }

    fn reserve(self: *BufWriter, additional: usize) Error!void {
        if (self.buf.items.len > self.max_bytes) return error.MessageTooLarge;
        if (additional > self.max_bytes - self.buf.items.len) return error.MessageTooLarge;
        self.buf.ensureUnusedCapacity(self.allocator, additional) catch return error.OutOfMemory;
    }

    pub fn appendRaw(self: *BufWriter, bytes: []const u8) Error!void {
        try self.reserve(bytes.len);
        self.buf.appendSliceAssumeCapacity(bytes);
    }

    pub fn writeByteRaw(self: *BufWriter, value: u8) Error!void {
        try self.reserve(1);
        self.buf.appendAssumeCapacity(value);
    }

    pub fn writeU16Raw(self: *BufWriter, value: u16) Error!void {
        try self.reserve(2);
        self.buf.appendAssumeCapacity(@intCast(value & 0xff));
        self.buf.appendAssumeCapacity(@intCast((value >> 8) & 0xff));
    }

    pub fn writeU32Raw(self: *BufWriter, value: u32) Error!void {
        try self.reserve(4);
        self.buf.appendAssumeCapacity(@intCast(value & 0xff));
        self.buf.appendAssumeCapacity(@intCast((value >> 8) & 0xff));
        self.buf.appendAssumeCapacity(@intCast((value >> 16) & 0xff));
        self.buf.appendAssumeCapacity(@intCast((value >> 24) & 0xff));
    }

    fn writeU64Raw(self: *BufWriter, value: u64) Error!void {
        try self.reserve(8);
        var index: usize = 0;
        while (index < 8) : (index += 1) {
            self.buf.appendAssumeCapacity(@intCast((value >> @intCast(index * 8)) & 0xff));
        }
    }

    pub fn alignTo(self: *BufWriter, alignment: usize) Error!void {
        if (alignment == 0) return error.InvalidValue;
        const remainder = self.buf.items.len % alignment;
        if (remainder == 0) return;
        const padding = alignment - remainder;
        try self.reserve(padding);
        var index: usize = 0;
        while (index < padding) : (index += 1) self.buf.appendAssumeCapacity(0);
    }

    pub fn writeByte(self: *BufWriter, value: u8) Error!void {
        try self.writeByteRaw(value);
    }

    pub fn writeBool(self: *BufWriter, value: bool) Error!void {
        try self.alignTo(4);
        try self.writeU32Raw(if (value) 1 else 0);
    }

    pub fn writeU16(self: *BufWriter, value: u16) Error!void {
        try self.alignTo(2);
        try self.writeU16Raw(value);
    }

    pub fn writeI16(self: *BufWriter, value: i16) Error!void {
        try self.writeU16(@bitCast(value));
    }

    pub fn writeU32(self: *BufWriter, value: u32) Error!void {
        try self.alignTo(4);
        try self.writeU32Raw(value);
    }

    pub fn writeI32(self: *BufWriter, value: i32) Error!void {
        try self.writeU32(@bitCast(value));
    }

    pub fn writeU64(self: *BufWriter, value: u64) Error!void {
        try self.alignTo(8);
        try self.writeU64Raw(value);
    }

    pub fn writeI64(self: *BufWriter, value: i64) Error!void {
        try self.writeU64(@bitCast(value));
    }

    pub fn writeString(self: *BufWriter, value: []const u8) Error!void {
        try validateUtf8String(value);
        if (value.len > std.math.maxInt(u32)) return error.InvalidString;
        try self.alignTo(4);
        try self.writeU32Raw(@intCast(value.len));
        try self.appendRaw(value);
        try self.writeByteRaw(0);
    }

    pub fn writeObjectPath(self: *BufWriter, value: []const u8) Error!void {
        try validateObjectPath(value);
        try self.alignTo(4);
        try self.writeU32Raw(@intCast(value.len));
        try self.appendRaw(value);
        try self.writeByteRaw(0);
    }

    pub fn writeSignature(self: *BufWriter, signature: []const u8) Error!void {
        try validateSignature(signature);
        if (signature.len > max_signature_bytes) return error.InvalidSignature;
        try self.writeByteRaw(@intCast(signature.len));
        try self.appendRaw(signature);
        try self.writeByteRaw(0);
    }

    pub fn writeVariantHeader(self: *BufWriter, signature: []const u8) Error!void {
        try validateSingleCompleteType(signature);
        try self.writeSignature(signature);
        try self.alignTo(try typeAlignmentAt(signature, 0));
    }

    pub fn beginArray(self: *BufWriter, elem_align: usize) Error!ArrayStart {
        try self.alignTo(4);
        const len_pos = self.buf.items.len;
        try self.writeU32Raw(0);
        try self.alignTo(elem_align);
        return .{ .len_pos = len_pos, .content_start = self.buf.items.len };
    }

    pub fn endArray(self: *BufWriter, start: ArrayStart) Error!void {
        // D-Bus excludes the leading alignment from the byte count but
        // requires the alignment itself even for an empty array.
        const effective_len: u32 = @intCast(self.buf.items.len - start.content_start);
        self.buf.items[start.len_pos] = @intCast(effective_len & 0xff);
        self.buf.items[start.len_pos + 1] = @intCast((effective_len >> 8) & 0xff);
        self.buf.items[start.len_pos + 2] = @intCast((effective_len >> 16) & 0xff);
        self.buf.items[start.len_pos + 3] = @intCast((effective_len >> 24) & 0xff);
    }

    pub fn writeArrayBytes(self: *BufWriter, data: []const u8) Error!void {
        const start = try self.beginArray(1);
        try self.appendRaw(data);
        try self.endArray(start);
    }

    pub fn writeStringArray(self: *BufWriter, values: []const []const u8) Error!void {
        const start = try self.beginArray(4);
        for (values) |value| {
            try self.writeString(value);
        }
        try self.endArray(start);
    }

    /// Write an empty `a{sv}` dictionary.
    pub fn writeEmptyDict(self: *BufWriter, elem_align: usize) Error!void {
        const start = try self.beginArray(elem_align);
        try self.endArray(start);
    }
};

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

pub const ArrayReader = struct {
    reader: Reader,
    parent_after: usize,
    parent: ?*Reader = null,

    pub fn finish(self: *ArrayReader) Error!void {
        if (self.reader.pos != self.reader.end) return error.TrailingBytes;
        if (self.parent) |parent| {
            parent.pos = self.parent_after;
        }
    }
};

pub const Reader = struct {
    data: []const u8,
    pos: usize = 0,
    end: usize = undefined,

    pub fn init(data: []const u8) Reader {
        return .{ .data = data, .pos = 0, .end = data.len };
    }

    pub fn sub(data: []const u8, start: usize, end: usize) Error!Reader {
        if (start > end or end > data.len) return error.Truncated;
        return .{ .data = data, .pos = start, .end = end };
    }

    pub fn remaining(self: *const Reader) usize {
        return if (self.end >= self.pos) self.end - self.pos else 0;
    }

    fn ensure(self: *const Reader, count: usize) Error!void {
        if (self.pos > self.end or count > self.end - self.pos) return error.Truncated;
    }

    pub fn alignTo(self: *Reader, alignment: usize) Error!void {
        if (alignment == 0) return error.InvalidValue;
        const mod = self.pos % alignment;
        if (mod == 0) return;
        const padding = alignment - mod;
        try self.ensure(padding);
        for (self.data[self.pos .. self.pos + padding]) |padding_byte| {
            if (padding_byte != 0) return error.InvalidMessage;
        }
        self.pos += padding;
    }

    pub fn readByte(self: *Reader) Error!u8 {
        try self.ensure(1);
        const value = self.data[self.pos];
        self.pos += 1;
        return value;
    }

    pub fn readBool(self: *Reader) Error!bool {
        try self.alignTo(4);
        const value = try self.readU32();
        return switch (value) {
            0 => false,
            1 => true,
            else => error.InvalidValue,
        };
    }

    pub fn readRawU16(self: *Reader) Error!u16 {
        try self.ensure(2);
        const value: u16 = @as(u16, self.data[self.pos]) |
            (@as(u16, self.data[self.pos + 1]) << 8);
        self.pos += 2;
        return value;
    }

    pub fn readRawU32(self: *Reader) Error!u32 {
        try self.ensure(4);
        const value: u32 = @as(u32, self.data[self.pos]) |
            (@as(u32, self.data[self.pos + 1]) << 8) |
            (@as(u32, self.data[self.pos + 2]) << 16) |
            (@as(u32, self.data[self.pos + 3]) << 24);
        self.pos += 4;
        return value;
    }

    pub fn readRawU64(self: *Reader) Error!u64 {
        try self.ensure(8);
        var value: u64 = 0;
        var index: usize = 0;
        while (index < 8) : (index += 1) {
            value |= @as(u64, self.data[self.pos + index]) << @intCast(index * 8);
        }
        self.pos += 8;
        return value;
    }

    pub fn readU16(self: *Reader) Error!u16 {
        try self.alignTo(2);
        return self.readRawU16();
    }

    pub fn readI16(self: *Reader) Error!i16 {
        return @bitCast(try self.readU16());
    }

    pub fn readU32(self: *Reader) Error!u32 {
        try self.alignTo(4);
        return self.readRawU32();
    }

    pub fn readI32(self: *Reader) Error!i32 {
        return @bitCast(try self.readU32());
    }

    pub fn readU64(self: *Reader) Error!u64 {
        try self.alignTo(8);
        return self.readRawU64();
    }

    pub fn readI64(self: *Reader) Error!i64 {
        return @bitCast(try self.readU64());
    }

    pub fn readString(self: *Reader, max_len: usize) Error![]const u8 {
        try self.alignTo(4);
        const length = try self.readRawU32();
        if (length > max_len or length > self.remaining()) return error.InvalidString;
        const bytes = self.data[self.pos .. self.pos + length];
        try self.ensure(@as(usize, length) + 1);
        if (self.data[self.pos + length] != 0) return error.InvalidString;
        try validateUtf8String(bytes);
        self.pos += @as(usize, length) + 1;
        return bytes;
    }

    pub fn readObjectPath(self: *Reader, max_len: usize) Error![]const u8 {
        const path = try self.readString(max_len);
        try validateObjectPath(path);
        return path;
    }

    pub fn readSignature(self: *Reader, max_len: usize) Error![]const u8 {
        const length = try self.readByte();
        if (length > max_len or length > self.remaining()) return error.InvalidSignature;
        const bytes = self.data[self.pos .. self.pos + length];
        try self.ensure(@as(usize, length) + 1);
        if (self.data[self.pos + length] != 0) return error.InvalidSignature;
        try validateSignature(bytes);
        self.pos += @as(usize, length) + 1;
        return bytes;
    }

    pub fn readArray(self: *Reader, elem_align: usize) Error!ArrayReader {
        try self.alignTo(4);
        const length = try self.readRawU32();
        try self.alignTo(elem_align);
        if (length > self.remaining()) return error.Truncated;
        const start = self.pos;
        const content_end = start + @as(usize, length);
        const child = try Reader.sub(self.data, start, content_end);
        return .{ .reader = child, .parent_after = content_end, .parent = self };
    }

    pub fn readVariantHeader(self: *Reader) Error![]const u8 {
        const signature = try self.readSignature(max_signature_bytes);
        try validateSingleCompleteType(signature);
        try self.alignTo(try typeAlignmentAt(signature, 0));
        return signature;
    }

    /// Skip and validate one complete value described by `signature` starting
    /// at `sig_index`.
    pub fn skipValue(self: *Reader, signature: []const u8, sig_index: *usize, depth: usize) Error!void {
        return skipValueChecked(self, signature, sig_index, depth);
    }
};

fn skipSignatureType(signature: []const u8, index: *usize) Error!void {
    var parser = SigParser{ .text = signature, .index = index.* };
    try parser.parseComplete(true);
    index.* = parser.index;
}

fn skipValueChecked(reader: *Reader, signature: []const u8, sig_index: *usize, depth: usize) Error!void {
    if (depth >= max_nesting_depth) return error.TooDeep;
    if (sig_index.* >= signature.len) return error.InvalidSignature;
    const tag = signature[sig_index.*];
    switch (tag) {
        'y' => {
            sig_index.* += 1;
            _ = try reader.readByte();
        },
        'b' => {
            sig_index.* += 1;
            _ = try reader.readBool();
        },
        'n' => {
            sig_index.* += 1;
            _ = try reader.readI16();
        },
        'q', 'h' => {
            sig_index.* += 1;
            _ = try reader.readU16();
        },
        'i' => {
            sig_index.* += 1;
            _ = try reader.readI32();
        },
        'u' => {
            sig_index.* += 1;
            _ = try reader.readU32();
        },
        'x' => {
            sig_index.* += 1;
            _ = try reader.readI64();
        },
        't', 'd' => {
            sig_index.* += 1;
            _ = try reader.readU64();
        },
        's' => {
            sig_index.* += 1;
            _ = try reader.readString(16 * 1024 * 1024);
        },
        'o' => {
            sig_index.* += 1;
            _ = try reader.readObjectPath(1024);
        },
        'g' => {
            sig_index.* += 1;
            _ = try reader.readSignature(max_signature_bytes);
        },
        'v' => {
            sig_index.* += 1;
            const variant_sig = try reader.readSignature(max_signature_bytes);
            try validateSingleCompleteType(variant_sig);
            try reader.alignTo(try typeAlignmentAt(variant_sig, 0));
            var variant_index: usize = 0;
            try skipValueChecked(reader, variant_sig, &variant_index, depth + 1);
            if (variant_index != variant_sig.len) return error.InvalidSignature;
        },
        'a' => {
            sig_index.* += 1;
            if (sig_index.* >= signature.len) return error.InvalidSignature;
            const elem_start = sig_index.*;
            // Determine the end of the element signature first.
            var elem_end = elem_start;
            try skipSignatureType(signature, &elem_end);
            if (elem_end > signature.len) return error.InvalidSignature;
            const elem_sig = signature[elem_start..elem_end];
            const elem_align = try typeAlignmentAt(signature, elem_start);
            var array = try reader.readArray(elem_align);
            while (array.reader.pos < array.reader.end) {
                var elem_index: usize = 0;
                try skipValueChecked(&array.reader, elem_sig, &elem_index, depth + 1);
                if (elem_index != elem_sig.len) return error.InvalidSignature;
            }
            try array.finish();
            sig_index.* = elem_end;
        },
        '(' => {
            sig_index.* += 1;
            try reader.alignTo(8);
            var fields: usize = 0;
            while (true) {
                if (sig_index.* >= signature.len) return error.InvalidSignature;
                if (signature[sig_index.*] == ')') {
                    sig_index.* += 1;
                    if (fields == 0) return error.InvalidSignature;
                    return;
                }
                try skipValueChecked(reader, signature, sig_index, depth + 1);
                fields += 1;
            }
        },
        '{' => {
            sig_index.* += 1;
            try reader.alignTo(8);
            if (sig_index.* >= signature.len) return error.InvalidSignature;
            try skipValueChecked(reader, signature, sig_index, depth + 1);
            try skipValueChecked(reader, signature, sig_index, depth + 1);
            if (sig_index.* >= signature.len or signature[sig_index.*] != '}') return error.InvalidSignature;
            sig_index.* += 1;
        },
        else => return error.InvalidSignature,
    }
}

pub fn skipCompleteValue(reader: *Reader, signature: []const u8) Error!void {
    var index: usize = 0;
    try skipValueChecked(reader, signature, &index, 0);
    if (index != signature.len) return error.InvalidSignature;
}

// ---------------------------------------------------------------------------
// Message assembly and parsing
// ---------------------------------------------------------------------------

pub fn buildMessage(allocator: std.mem.Allocator, msg_type: MessageType, serial: u32, spec: HeaderSpec, body: []const u8, max_bytes: usize) Error![]u8 {
    if (serial == 0) return error.InvalidHeader;
    if (spec.signature) |sig| {
        try validateSignature(sig);
        if (body.len != 0 and sig.len == 0) return error.InvalidHeader;
    } else if (body.len != 0) {
        return error.InvalidHeader;
    }
    if (body.len > std.math.maxInt(u32)) return error.MessageTooLarge;
    if (body.len > max_bytes) return error.MessageTooLarge;

    var fields = BufWriter.init(allocator, max_bytes);
    defer fields.deinit();

    if (spec.path) |value| {
        try fields.alignTo(8);
        try fields.writeByte(HeaderField.path);
        try fields.writeVariantHeader("o");
        try fields.writeObjectPath(value);
    }
    if (spec.interface) |value| {
        try fields.alignTo(8);
        try fields.writeByte(HeaderField.interface);
        try fields.writeVariantHeader("s");
        try fields.writeString(value);
    }
    if (spec.member) |value| {
        try fields.alignTo(8);
        try fields.writeByte(HeaderField.member);
        try fields.writeVariantHeader("s");
        try fields.writeString(value);
    }
    if (spec.error_name) |value| {
        try fields.alignTo(8);
        try fields.writeByte(HeaderField.error_name);
        try fields.writeVariantHeader("s");
        try fields.writeString(value);
    }
    if (spec.reply_serial) |value| {
        try fields.alignTo(8);
        try fields.writeByte(HeaderField.reply_serial);
        try fields.writeVariantHeader("u");
        try fields.writeU32(value);
    }
    if (spec.destination) |value| {
        try fields.alignTo(8);
        try fields.writeByte(HeaderField.destination);
        try fields.writeVariantHeader("s");
        try fields.writeString(value);
    }
    if (spec.sender) |value| {
        try fields.alignTo(8);
        try fields.writeByte(HeaderField.sender);
        try fields.writeVariantHeader("s");
        try fields.writeString(value);
    }
    if (spec.signature) |value| {
        try fields.alignTo(8);
        try fields.writeByte(HeaderField.signature);
        try fields.writeVariantHeader("g");
        try fields.writeSignature(value);
    }

    var out = std.ArrayListUnmanaged(u8).empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, 16 + fields.buf.items.len + 8 + body.len);
    // Fixed header, patched below.
    try out.appendNTimes(allocator, 0, 12);
    // Header fields array length at offset 12, fields start at 16 (8 aligned).
    try out.appendNTimes(allocator, 0, 4);
    try out.appendSlice(allocator, fields.buf.items);
    // Pad to body alignment (8).
    while (out.items.len % 8 != 0) try out.append(allocator, 0);
    const body_start = out.items.len;
    try out.appendSlice(allocator, body);
    if (out.items.len > max_bytes) return error.MessageTooLarge;
    const fields_len: u32 = @intCast(fields.buf.items.len);
    out.items[0] = 'l';
    out.items[1] = @backingInt(msg_type);
    out.items[2] = 0;
    out.items[3] = 1;
    writeLe32(out.items[4..8], @intCast(body.len));
    writeLe32(out.items[8..12], serial);
    writeLe32(out.items[12..16], fields_len);
    _ = body_start;
    return out.toOwnedSlice(allocator);
}

pub fn buildMethodCall(
    allocator: std.mem.Allocator,
    serial: u32,
    destination: []const u8,
    path: []const u8,
    interface: []const u8,
    member: []const u8,
    signature: []const u8,
    body: []const u8,
) Error![]u8 {
    return buildMessage(allocator, .method_call, serial, .{
        .path = path,
        .interface = interface,
        .member = member,
        .destination = destination,
        .signature = if (signature.len == 0) null else signature,
    }, body, max_message_bytes_default);
}

pub fn buildMethodReturn(
    allocator: std.mem.Allocator,
    serial: u32,
    reply_serial: u32,
    destination: ?[]const u8,
    signature: []const u8,
    body: []const u8,
) Error![]u8 {
    return buildMessage(allocator, .method_return, serial, .{
        .reply_serial = reply_serial,
        .destination = destination,
        .signature = if (signature.len == 0) null else signature,
    }, body, max_message_bytes_default);
}

pub fn buildErrorReply(
    allocator: std.mem.Allocator,
    serial: u32,
    reply_serial: u32,
    destination: ?[]const u8,
    error_name: []const u8,
    message: []const u8,
) Error![]u8 {
    var body = BufWriter.init(allocator, 4096);
    defer body.deinit();
    try body.writeString(message);
    return buildMessage(allocator, .@"error", serial, .{
        .reply_serial = reply_serial,
        .destination = destination,
        .error_name = error_name,
        .signature = "s",
    }, body.items(), max_message_bytes_default);
}

pub fn buildSignal(
    allocator: std.mem.Allocator,
    serial: u32,
    path: []const u8,
    interface: []const u8,
    member: []const u8,
    signature: []const u8,
    body: []const u8,
) Error![]u8 {
    return buildMessage(allocator, .signal, serial, .{
        .path = path,
        .interface = interface,
        .member = member,
        .signature = if (signature.len == 0) null else signature,
    }, body, max_message_bytes_default);
}

fn writeLe32(dest: []u8, value: u32) void {
    dest[0] = @intCast(value & 0xff);
    dest[1] = @intCast((value >> 8) & 0xff);
    dest[2] = @intCast((value >> 16) & 0xff);
    dest[3] = @intCast((value >> 24) & 0xff);
}

fn readLe32(data: []const u8) u32 {
    return @as(u32, data[0]) |
        (@as(u32, data[1]) << 8) |
        (@as(u32, data[2]) << 16) |
        (@as(u32, data[3]) << 24);
}

pub fn parseMessage(data: []const u8, max_bytes: usize) Error!Message {
    if (data.len < 16) return error.Truncated;
    if (data.len > max_bytes) return error.MessageTooLarge;
    if (data[0] != 'l') return error.InvalidHeader;
    const type_value = data[1];
    if (type_value < 1 or type_value > 4) return error.InvalidHeader;
    const msg_type: MessageType = @fromBackingInt(@intCast(type_value));
    const flags = data[2];
    if ((flags & ~@as(u8, 0x07)) != 0) return error.InvalidHeader;
    if (data[3] != 1) return error.InvalidHeader;
    const body_len = readLe32(data[4..8]);
    const serial = readLe32(data[8..12]);
    if (serial == 0) return error.InvalidHeader;
    const fields_len = readLe32(data[12..16]);
    if (fields_len > data.len - 16) return error.Truncated;
    const fields_end = 16 + @as(usize, fields_len);

    var header = HeaderFields{};
    var seen: u32 = 0;
    var reader = try Reader.sub(data, 16, fields_end);
    while (reader.pos < reader.end) {
        try reader.alignTo(8);
        if (reader.pos >= reader.end) break;
        const code = try reader.readByte();
        if (code == 0 or code > 9) return error.InvalidHeader;
        const bit = @as(u32, 1) << @intCast(code);
        if ((seen & bit) != 0) return error.InvalidHeader;
        seen |= bit;
        const variant_sig = try reader.readVariantHeader();
        switch (code) {
            HeaderField.path => {
                if (!std.mem.eql(u8, variant_sig, "o")) return error.InvalidHeader;
                header.path = try reader.readObjectPath(1024);
            },
            HeaderField.interface => {
                if (!std.mem.eql(u8, variant_sig, "s")) return error.InvalidHeader;
                header.interface = try reader.readString(1024);
            },
            HeaderField.member => {
                if (!std.mem.eql(u8, variant_sig, "s")) return error.InvalidHeader;
                header.member = try reader.readString(1024);
            },
            HeaderField.error_name => {
                if (!std.mem.eql(u8, variant_sig, "s")) return error.InvalidHeader;
                header.error_name = try reader.readString(1024);
            },
            HeaderField.reply_serial => {
                if (!std.mem.eql(u8, variant_sig, "u")) return error.InvalidHeader;
                header.reply_serial = try reader.readU32();
            },
            HeaderField.destination => {
                if (!std.mem.eql(u8, variant_sig, "s")) return error.InvalidHeader;
                header.destination = try reader.readString(1024);
            },
            HeaderField.sender => {
                if (!std.mem.eql(u8, variant_sig, "s")) return error.InvalidHeader;
                header.sender = try reader.readString(1024);
            },
            HeaderField.signature => {
                if (!std.mem.eql(u8, variant_sig, "g")) return error.InvalidHeader;
                header.signature = try reader.readSignature(max_signature_bytes);
            },
            HeaderField.unix_fds => {
                if (!std.mem.eql(u8, variant_sig, "u")) return error.InvalidHeader;
                _ = try reader.readU32();
            },
            else => return error.InvalidHeader,
        }
    }
    if (reader.pos != reader.end) return error.InvalidHeader;

    var absolute = Reader{ .data = data, .pos = fields_end, .end = data.len };
    try absolute.alignTo(8);
    const body_start = absolute.pos;
    if (body_len > data.len - body_start) return error.Truncated;
    if (body_start + @as(usize, body_len) != data.len) return error.TrailingBytes;
    const body = data[body_start .. body_start + @as(usize, body_len)];

    const signature = header.signature orelse "";
    if (body.len == 0) {
        if (signature.len != 0) {
            // An empty body can still describe empty containers only if the
            // signature itself is empty; BlueZ always omits it for void calls.
        }
    } else if (signature.len == 0) {
        return error.InvalidHeader;
    }

    switch (msg_type) {
        .method_call => {
            if (header.path == null or header.member == null or header.interface == null) return error.InvalidHeader;
        },
        .method_return => {
            if (header.reply_serial == null) return error.InvalidHeader;
        },
        .@"error" => {
            if (header.reply_serial == null or header.error_name == null) return error.InvalidHeader;
        },
        .signal => {
            if (header.path == null or header.member == null or header.interface == null) return error.InvalidHeader;
        },
    }

    // Validate the body against the declared signature without allocating.
    if (signature.len != 0) {
        var body_reader = Reader.init(body);
        var index: usize = 0;
        while (index < signature.len) {
            try skipValueChecked(&body_reader, signature, &index, 0);
        }
        if (body_reader.pos != body_reader.end) return error.TrailingBytes;
    } else if (body.len != 0) {
        return error.InvalidHeader;
    }

    return .{
        .msg_type = msg_type,
        .flags = flags,
        .serial = serial,
        .header = header,
        .body = body,
        .raw = data,
    };
}

// ---------------------------------------------------------------------------
// BlueZ body helpers
// ---------------------------------------------------------------------------

pub fn parseMethodReturnString(body: []const u8, max_len: usize) Error![]const u8 {
    var reader = Reader.init(body);
    const value = try reader.readString(max_len);
    if (reader.pos != reader.end) return error.TrailingBytes;
    return value;
}

pub fn parseMethodReturnBytes(body: []const u8, max_len: usize) Error![]const u8 {
    var reader = Reader.init(body);
    var array = try reader.readArray(1);
    if (array.reader.end - array.reader.pos > max_len) return error.MessageTooLarge;
    const slice = array.reader.data[array.reader.pos..array.reader.end];
    array.reader.pos = array.reader.end;
    try array.finish();
    if (reader.pos != reader.end) return error.TrailingBytes;
    return slice;
}

pub fn parseErrorString(body: []const u8, max_len: usize) ?[]const u8 {
    return parseMethodReturnString(body, max_len) catch null;
}

test "uuid parsing and canonical formatting" {
    const parsed = parseUuid("0000180f-0000-1000-8000-00805f9b34fb") orelse return error.TestUnexpectedResult;
    try std.testing.expect(uuidEql(parsed, battery_service_uuid));
    try std.testing.expect(uuidEql(parseUuid("180f").?, battery_service_uuid));
    try std.testing.expect(uuidEql(parseUuid("00002a19").?, battery_level_uuid));
    try std.testing.expect(parseUuid("not-a-uuid") == null);
    var buffer: [36]u8 = undefined;
    try std.testing.expectEqualStrings("0000180f-0000-1000-8000-00805f9b34fb", formatUuid(parsed, &buffer));
}

test "BlueZ GetManagedObjects includes element alignment for a final empty property dictionary" {
    // Minimized wire body from BlueZ, independent of our array encoder.
    // The properties length is zero, but its four alignment bytes belong
    // to the containing interfaces array, not to another dictionary entry.
    const body = "\x40\x00\x00\x00\x00\x00\x00\x00" ++
        "\x0a\x00\x00\x00/org/bluez\x00\x00" ++
        "\x28\x00\x00\x00\x00\x00\x00\x00" ++
        "\x18\x00\x00\x00org.bluez.HealthManager1\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00";
    const frame = try buildMessage(std.testing.allocator, .method_return, 7, .{
        .reply_serial = 1,
        .signature = "a{oa{sa{sv}}}",
    }, body, 256);
    defer std.testing.allocator.free(frame);
    const message = try parseMessage(frame, 256);
    var reader = Reader.init(message.body);
    var objects = try reader.readArray(8);
    try std.testing.expectEqualStrings("/org/bluez", try objects.reader.readObjectPath(64));
    var interfaces = try objects.reader.readArray(8);
    try std.testing.expectEqualStrings("org.bluez.HealthManager1", try interfaces.reader.readString(64));
    var properties = try interfaces.reader.readArray(8);
    try std.testing.expectEqual(@as(usize, 0), properties.reader.remaining());
    try properties.finish();
    try interfaces.finish();
    try objects.finish();
    try std.testing.expectEqual(@as(usize, 0), reader.remaining());

    frame[frame.len - 1] = 1;
    try std.testing.expectError(error.InvalidMessage, parseMessage(frame, 256));
    var truncated = Reader.init(body[body.len - 8 .. body.len - 4]);
    try std.testing.expectError(error.Truncated, truncated.readArray(8));

    var writer = BufWriter.init(std.testing.allocator, 8);
    defer writer.deinit();
    try writer.writeEmptyDict(8);
    try std.testing.expectEqualSlices(u8, body[body.len - 8 ..], writer.items());
}

test "message round trip and strict validation" {
    const allocator = std.testing.allocator;
    var body = BufWriter.init(allocator, 1024);
    defer body.deinit();
    try body.writeString("hello");
    try body.writeEmptyDict(8);
    const frame = try buildMethodCall(allocator, 7, "org.bluez", "/org/bluez/hci0", "org.bluez.Adapter1", "SetDiscoveryFilter", "sa{sv}", body.items());
    defer allocator.free(frame);
    const message = try parseMessage(frame, max_message_bytes_default);
    try std.testing.expectEqual(MessageType.method_call, message.msg_type);
    try std.testing.expectEqual(@as(u32, 7), message.serial);
    try std.testing.expectEqualStrings("org.bluez", message.header.destination.?);
    try std.testing.expectEqualStrings("sa{sv}", message.bodySignature());
    var reader = Reader.init(message.body);
    try std.testing.expectEqualStrings("hello", try reader.readString(64));

    // Corrupt endianness and body length.
    var bad = try allocator.dupe(u8, frame);
    defer allocator.free(bad);
    bad[0] = 'B';
    try std.testing.expectError(error.InvalidHeader, parseMessage(bad, max_message_bytes_default));
    bad[0] = 'l';
    bad[4] = 0xff;
    try std.testing.expectError(error.Truncated, parseMessage(bad, max_message_bytes_default));
}

test "skip values handles nested containers" {
    const allocator = std.testing.allocator;
    var writer = BufWriter.init(allocator, 4096);
    defer writer.deinit();
    const start = try writer.beginArray(8);
    try writer.alignTo(8);
    try writer.writeString("org.bluez.Adapter1");
    try writer.writeVariantHeader("a{sv}");
    const inner = try writer.beginArray(8);
    try writer.alignTo(8);
    try writer.writeString("Powered");
    try writer.writeVariantHeader("b");
    try writer.writeBool(true);
    try writer.endArray(inner);
    try writer.endArray(start);

    var reader = Reader.init(writer.items());
    var array = try reader.readArray(8);
    try array.reader.alignTo(8);
    try std.testing.expectEqualStrings("org.bluez.Adapter1", try array.reader.readString(128));
    const variant_sig = try array.reader.readVariantHeader();
    try std.testing.expectEqualStrings("a{sv}", variant_sig);
    var sig_index: usize = 0;
    try skipValueChecked(&array.reader, variant_sig, &sig_index, 0);
    try std.testing.expectEqual(variant_sig.len, sig_index);
    try array.finish();
    try std.testing.expectEqual(reader.end, reader.pos);
}
