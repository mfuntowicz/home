//! Bounded CoAP-over-DTLS and strict CBOR codec for Samsung SmartThings OCF
//! appliances, plus the resource-to-capability mapping used by the driver.
//!
//! All parsers validate lengths, nesting, duplicate keys and numeric ranges
//! before exposing values. Transport response buffers are copied immediately
//! and never retained across a `DtlsTransport` call.

const std = @import("std");
const h = @import("home");

pub const integration_id = "smartthings";
pub const secret_key = "client_credential";
pub const settings_json = "{}";
pub const capability_endpoint = "main";
pub const device_display_name = "Samsung SmartThings";

pub const default_port: u16 = 49154;
pub const dtls_open_timeout_ms: u32 = 12_000;
pub const default_operation_timeout_ms: u32 = 3_000;
pub const close_timeout_ms: u32 = 1_000;
pub const mtu: u16 = 1200;

pub const max_settings_bytes: usize = 1_024;
pub const max_di_len: usize = 128;
pub const max_pem_bytes: usize = 32 * 1024;
pub const max_text_bytes: usize = 16 * 1024;

pub const content_format_cbor: u16 = 60;

pub const path_oic_d = "/oic/d";
pub const path_device = "/device/0";
pub const path_operational = "/operational/state/vs/0";
pub const path_energy = "/energy/consumption/vs/0";
pub const path_remote = "/remotectrl/vs/0";
pub const path_power = "/power/vs/0";
pub const path_power0 = "/power/0";
pub const path_washer = "/washer/vs/0";
pub const path_sanitize = "/airdresseroption/sanitize/vs/0";
pub const path_setinfo = "/wm/setinfo/vs/0";

pub const leaf_paths = [_][]const u8{
    path_operational,
    path_energy,
    path_remote,
    path_power,
    path_washer,
    path_sanitize,
    path_setinfo,
};

pub const key_state = "x.com.samsung.da.state";
pub const key_remaining = "x.com.samsung.da.remainingTime";
pub const key_instantaneous = "x.com.samsung.da.instantaneousPower";
pub const key_instantaneous_unit = "x.com.samsung.da.instantaneousPowerUnit";
pub const key_cumulative = "x.com.samsung.da.cumulativePower";
pub const key_cumulative_unit = "x.com.samsung.da.cumulativeUnit";
pub const key_remote = "x.com.samsung.da.remoteControlEnabled";
pub const key_power = "x.com.samsung.da.power";
pub const key_wrinkle = "x.com.samsung.da.wrinklePrevent";
pub const key_sanitize = "x.com.samsung.da.sanitize";
pub const key_supported_sanitize = "x.com.samsung.da.supportedSanitize";
pub const key_without_sc = "x.com.samsung.da.isModelSettingWithoutSC";
pub const key_power_onoff = "x.com.samsung.da.isModelSettingPowerOnOff";

pub fn portAllowed(port: u16) bool {
    return (port >= 49152 and port <= 49160) or port == 5684;
}

pub fn validDi(value: []const u8) bool {
    if (value.len == 0 or value.len > max_di_len) return false;
    if (!std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |character| {
        if (character <= 0x20 or character >= 0x7f) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// CoAP

pub const CoapType = enum(u2) {
    confirmable = 0,
    non_confirmable = 1,
    acknowledgement = 2,
    reset = 3,
};

pub const CoapMethod = enum(u8) {
    get = 1,
    post = 2,
};

pub const code_empty: u8 = 0;
pub const code_get: u8 = 1;
pub const code_post: u8 = 2;
pub const code_created: u8 = 65;
pub const code_deleted: u8 = 66;
pub const code_valid: u8 = 67;
pub const code_changed: u8 = 68;
pub const code_content: u8 = 69;
pub const code_continue: u8 = 95;

pub fn codeClass(code: u8) u8 {
    return code >> 5;
}

pub fn isSuccessCode(code: u8) bool {
    return code >= 64 and code < 96;
}

pub fn isClientErrorCode(code: u8) bool {
    return code >= 128 and code < 160;
}

pub fn isServerErrorCode(code: u8) bool {
    return code >= 160;
}

pub const max_options: usize = 32;
pub const max_coap_message_bytes: usize = 70 * 1024;
pub const max_option_value_bytes: usize = 1024;
pub const max_block_blocks: usize = 64;
pub const max_block_payload_bytes: usize = 64 * 1024;

pub const Option = struct {
    number: u16,
    value: []const u8,
};

pub const Block2 = struct {
    num: u32,
    more: bool = false,
    szx: u3,

    pub fn validate(self: Block2) h.DriverError!void {
        if (self.num > 0xfffff) return error.InvalidConfig;
        if (@as(u8, self.szx) == 7) return error.InvalidConfig;
    }

    pub fn blockSize(self: Block2) usize {
        return @as(usize, 1) << (@as(u4, @intCast(self.szx)) + 4);
    }

    pub fn decodeValue(value: []const u8) h.DriverError!Block2 {
        if (value.len == 0 or value.len > 3) return error.InvalidResponse;
        var raw: u32 = 0;
        for (value) |byte| raw = (raw << 8) | @as(u32, byte);
        const szx_bits = raw & 0x7;
        if (szx_bits == 7) return error.InvalidResponse;
        return .{
            .num = raw >> 4,
            .more = (raw & 0x08) != 0,
            .szx = @intCast(szx_bits),
        };
    }

    pub fn encodeValue(self: Block2, buffer: *[3]u8) h.DriverError![]const u8 {
        if (self.num > 0xfffff) return error.InvalidConfig;
        if (@as(u8, self.szx) == 7) return error.InvalidConfig;
        const raw: u32 = (self.num << 4) | (if (self.more) @as(u32, 0x08) else 0) | @as(u32, self.szx);
        if (raw <= 0xff) {
            buffer[0] = @intCast(raw);
            return buffer[0..1];
        }
        if (raw <= 0xffff) {
            buffer[0] = @intCast(raw >> 8);
            buffer[1] = @intCast(raw & 0xff);
            return buffer[0..2];
        }
        buffer[0] = @intCast(raw >> 16);
        buffer[1] = @intCast((raw >> 8) & 0xff);
        buffer[2] = @intCast(raw & 0xff);
        return buffer[0..3];
    }
};

pub const Message = struct {
    msg_type: CoapType,
    code: u8,
    mid: u16,
    token: [8]u8 = @splat(0),
    token_len: usize = 0,
    options: [max_options]Option = undefined,
    option_count: usize = 0,
    payload: []const u8 = &.{},

    pub fn tokenSlice(self: *const Message) []const u8 {
        return self.token[0..self.token_len];
    }

    pub fn firstOption(self: *const Message, number: u16) ?[]const u8 {
        for (self.options[0..self.option_count]) |option| {
            if (option.number == number) return option.value;
        }
        return null;
    }

    pub fn countOption(self: *const Message, number: u16) usize {
        var count: usize = 0;
        for (self.options[0..self.option_count]) |option| {
            if (option.number == number) count += 1;
        }
        return count;
    }
};

fn extendOptionNibble(nibble: u8, input: []const u8, offset: *usize) h.DriverError!u32 {
    return switch (nibble) {
        0...12 => @as(u32, nibble),
        13 => blk: {
            if (offset.* >= input.len) return error.InvalidResponse;
            const byte = input[offset.*];
            offset.* += 1;
            break :blk 13 + @as(u32, byte);
        },
        14 => blk: {
            if (input.len - offset.* < 2) return error.InvalidResponse;
            const high = input[offset.*];
            const low = input[offset.* + 1];
            offset.* += 2;
            break :blk 269 + (@as(u32, high) << 8) + @as(u32, low);
        },
        else => error.InvalidResponse,
    };
}

fn parseOptionUint(value: []const u8, max_bytes: usize) h.DriverError!u32 {
    if (value.len > max_bytes or value.len > 4) return error.InvalidResponse;
    var result: u32 = 0;
    for (value) |byte| result = (result << 8) | @as(u32, byte);
    return result;
}

fn singleOption(msg: *const Message, number: u16) h.DriverError!?[]const u8 {
    var found: ?[]const u8 = null;
    for (msg.options[0..msg.option_count]) |option| {
        if (option.number != number) continue;
        if (found != null) return error.InvalidResponse;
        found = option.value;
    }
    return found;
}

pub fn contentFormatOf(msg: *const Message) h.DriverError!?u16 {
    const value = (try singleOption(msg, 12)) orelse return null;
    const parsed = try parseOptionUint(value, 2);
    if (parsed > std.math.maxInt(u16)) return error.InvalidResponse;
    return @intCast(parsed);
}

pub fn acceptOf(msg: *const Message) h.DriverError!?u16 {
    const value = (try singleOption(msg, 17)) orelse return null;
    const parsed = try parseOptionUint(value, 2);
    if (parsed > std.math.maxInt(u16)) return error.InvalidResponse;
    return @intCast(parsed);
}

pub fn block2Of(msg: *const Message) h.DriverError!?Block2 {
    const value = (try singleOption(msg, 23)) orelse return null;
    return try Block2.decodeValue(value);
}

pub fn parseMessage(input: []const u8) h.DriverError!Message {
    if (input.len < 4 or input.len > max_coap_message_bytes) return error.InvalidResponse;
    const first = input[0];
    if ((first >> 6) != 1) return error.InvalidResponse;
    const token_len: usize = first & 0x0f;
    if (token_len > 8) return error.InvalidResponse;
    const msg_type: CoapType = @fromBackingInt(@intCast(@as(u2, @intCast((first >> 4) & 0x03))));
    const code = input[1];
    const mid: u16 = (@as(u16, input[2]) << 8) | @as(u16, input[3]);

    var message = Message{
        .msg_type = msg_type,
        .code = code,
        .mid = mid,
        .token_len = token_len,
    };
    @memset(&message.token, 0);
    if (input.len < 4 + token_len) return error.InvalidResponse;
    @memcpy(message.token[0..token_len], input[4 .. 4 + token_len]);

    var offset: usize = 4 + token_len;
    var previous_number: u32 = 0;
    var payload: []const u8 = &.{};
    while (offset < input.len) {
        const header = input[offset];
        offset += 1;
        if (header == 0xff) {
            if (offset >= input.len) return error.InvalidResponse;
            payload = input[offset..];
            offset = input.len;
            break;
        }
        const delta = try extendOptionNibble(header >> 4, input, &offset);
        const length_u32 = try extendOptionNibble(header & 0x0f, input, &offset);
        const option_number = previous_number + delta;
        if (option_number > std.math.maxInt(u16)) return error.InvalidResponse;
        if (length_u32 > max_option_value_bytes) return error.InvalidResponse;
        const length: usize = @intCast(length_u32);
        if (length > input.len - offset) return error.InvalidResponse;
        if (message.option_count >= max_options) return error.InvalidResponse;
        message.options[message.option_count] = .{
            .number = @intCast(option_number),
            .value = input[offset .. offset + length],
        };
        message.option_count += 1;
        previous_number = option_number;
        offset += length;
    }
    message.payload = payload;

    if (code == code_empty) {
        if (message.option_count != 0 or message.payload.len != 0 or token_len != 0) {
            return error.InvalidResponse;
        }
    }
    if (msg_type == .reset and code != code_empty) return error.InvalidResponse;
    return message;
}

pub fn encodeEmptyAck(mid: u16) [4]u8 {
    return .{
        0x60,
        code_empty,
        @intCast(mid >> 8),
        @intCast(mid & 0xff),
    };
}

fn appendOption(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    previous_number: *u32,
    number: u16,
    value: []const u8,
) h.DriverError!void {
    if (@as(u32, number) < previous_number.*) return error.InvalidConfig;
    if (value.len > 65804) return error.InvalidConfig;
    const delta = @as(u32, number) - previous_number.*;
    const length: u32 = @intCast(value.len);
    const delta_nibble: u8 = if (delta < 13) @intCast(delta) else if (delta < 269) 13 else 14;
    const length_nibble: u8 = if (length < 13) @intCast(length) else if (length < 269) 13 else 14;
    try out.append(allocator, (delta_nibble << 4) | length_nibble);
    if (delta >= 13) {
        if (delta < 269) {
            try out.append(allocator, @intCast(delta - 13));
        } else {
            const extension: u16 = @intCast(delta - 269);
            try out.append(allocator, @as(u8, @intCast(extension >> 8)));
            try out.append(allocator, @as(u8, @intCast(extension & 0xff)));
        }
    }
    if (length >= 13) {
        if (length < 269) {
            try out.append(allocator, @intCast(length - 13));
        } else {
            const extension: u16 = @intCast(length - 269);
            try out.append(allocator, @as(u8, @intCast(extension >> 8)));
            try out.append(allocator, @as(u8, @intCast(extension & 0xff)));
        }
    }
    try out.appendSlice(allocator, value);
    previous_number.* = number;
}

fn encodeUintOption(value: u16, buffer: *[2]u8) []const u8 {
    if (value == 0) return buffer[0..0];
    if (value <= 0xff) {
        buffer[0] = @intCast(value);
        return buffer[0..1];
    }
    buffer[0] = @intCast(value >> 8);
    buffer[1] = @intCast(value & 0xff);
    return buffer[0..2];
}

fn appendPathOptions(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    previous_number: *u32,
    path: []const u8,
) h.DriverError!void {
    if (path.len == 0 or path.len > 512 or path[0] != '/') return error.InvalidConfig;
    if (path.len == 1) return;
    var index: usize = 1;
    var segments: usize = 0;
    while (index < path.len) {
        const start = index;
        while (index < path.len and path[index] != '/') : (index += 1) {}
        const segment = path[start..index];
        if (segment.len == 0 or segment.len > 255) return error.InvalidConfig;
        segments += 1;
        if (segments > 16) return error.InvalidConfig;
        try appendOption(out, allocator, previous_number, 11, segment);
        if (index < path.len) index += 1;
    }
}

fn appendQueryOptions(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    previous_number: *u32,
    query: []const u8,
) h.DriverError!void {
    if (query.len == 0) return;
    if (query.len > 512 or query[0] == '?') return error.InvalidConfig;
    var index: usize = 0;
    var segments: usize = 0;
    while (index < query.len) {
        const start = index;
        while (index < query.len and query[index] != '&') : (index += 1) {}
        const segment = query[start..index];
        if (segment.len == 0 or segment.len > 255) return error.InvalidConfig;
        segments += 1;
        if (segments > 16) return error.InvalidConfig;
        try appendOption(out, allocator, previous_number, 15, segment);
        if (index < query.len) index += 1;
    }
}

pub const Request = struct {
    method: CoapMethod = .get,
    path: []const u8,
    query: []const u8 = "",
    token: []const u8 = &.{},
    mid: u16 = 0,
    accept: ?u16 = content_format_cbor,
    content_format: ?u16 = null,
    payload: []const u8 = &.{},
    block2: ?Block2 = null,
    msg_type: CoapType = .confirmable,
};

pub fn encodeRequest(allocator: std.mem.Allocator, request: Request) h.DriverError![]u8 {
    if (request.token.len > 8) return error.InvalidConfig;
    if (request.payload.len > max_block_payload_bytes) return error.InvalidConfig;
    if (request.method == .get and request.payload.len != 0) return error.InvalidConfig;
    if (request.msg_type == .acknowledgement or request.msg_type == .reset) return error.InvalidConfig;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    const first: u8 = 0x40 | (@as(u8, @backingInt(request.msg_type)) << 4) | @as(u8, @intCast(request.token.len));
    try out.append(allocator, first);
    try out.append(allocator, @backingInt(request.method));
    try out.append(allocator, @intCast(request.mid >> 8));
    try out.append(allocator, @intCast(request.mid & 0xff));
    try out.appendSlice(allocator, request.token);

    var previous_number: u32 = 0;
    try appendPathOptions(&out, allocator, &previous_number, request.path);
    if (request.content_format) |format| {
        var format_buffer: [2]u8 = undefined;
        try appendOption(&out, allocator, &previous_number, 12, encodeUintOption(format, &format_buffer));
    }
    try appendQueryOptions(&out, allocator, &previous_number, request.query);
    if (request.accept) |accept| {
        var accept_buffer: [2]u8 = undefined;
        try appendOption(&out, allocator, &previous_number, 17, encodeUintOption(accept, &accept_buffer));
    }
    if (request.block2) |block| {
        var block_buffer: [3]u8 = undefined;
        try appendOption(&out, allocator, &previous_number, 23, try block.encodeValue(&block_buffer));
    }
    if (request.payload.len != 0) {
        try out.append(allocator, 0xff);
        try out.appendSlice(allocator, request.payload);
    }
    if (out.items.len > max_coap_message_bytes) return error.InvalidConfig;
    return out.toOwnedSlice(allocator);
}

pub fn encodeResponse(
    allocator: std.mem.Allocator,
    msg_type: CoapType,
    code: u8,
    mid: u16,
    token: []const u8,
    content_format: ?u16,
    block2: ?Block2,
    payload: []const u8,
) h.DriverError![]u8 {
    if (token.len > 8) return error.InvalidConfig;
    if (payload.len > max_block_payload_bytes) return error.InvalidConfig;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const first: u8 = 0x40 | (@as(u8, @backingInt(msg_type)) << 4) | @as(u8, @intCast(token.len));
    try out.append(allocator, first);
    try out.append(allocator, code);
    try out.append(allocator, @intCast(mid >> 8));
    try out.append(allocator, @intCast(mid & 0xff));
    try out.appendSlice(allocator, token);

    var previous_number: u32 = 0;
    if (content_format) |format| {
        var format_buffer: [2]u8 = undefined;
        try appendOption(&out, allocator, &previous_number, 12, encodeUintOption(format, &format_buffer));
    }
    if (block2) |block| {
        var block_buffer: [3]u8 = undefined;
        try appendOption(&out, allocator, &previous_number, 23, try block.encodeValue(&block_buffer));
    }
    if (payload.len != 0) {
        try out.append(allocator, 0xff);
        try out.appendSlice(allocator, payload);
    }
    if (out.items.len > max_coap_message_bytes) return error.InvalidConfig;
    return out.toOwnedSlice(allocator);
}

pub fn pathFromMessage(msg: *const Message, buffer: []u8) h.DriverError![]const u8 {
    var length: usize = 0;
    var segments: usize = 0;
    for (msg.options[0..msg.option_count]) |option| {
        if (option.number != 11) continue;
        if (option.value.len == 0 or option.value.len > 255) return error.InvalidResponse;
        segments += 1;
        if (segments > 16) return error.InvalidResponse;
        if (length == 0) {
            if (buffer.len < 1) return error.InvalidResponse;
            buffer[0] = '/';
            length = 1;
        } else {
            if (length >= buffer.len) return error.InvalidResponse;
            buffer[length] = '/';
            length += 1;
        }
        if (length + option.value.len > buffer.len) return error.InvalidResponse;
        @memcpy(buffer[length .. length + option.value.len], option.value);
        length += option.value.len;
    }
    if (segments == 0) {
        if (buffer.len < 1) return error.InvalidResponse;
        buffer[0] = '/';
        return buffer[0..1];
    }
    return buffer[0..length];
}

pub fn queryFromMessage(msg: *const Message, buffer: []u8) h.DriverError![]const u8 {
    var length: usize = 0;
    var segments: usize = 0;
    for (msg.options[0..msg.option_count]) |option| {
        if (option.number != 15) continue;
        if (option.value.len == 0 or option.value.len > 255) return error.InvalidResponse;
        segments += 1;
        if (segments > 16) return error.InvalidResponse;
        if (length != 0) {
            if (length >= buffer.len) return error.InvalidResponse;
            buffer[length] = '&';
            length += 1;
        }
        if (length + option.value.len > buffer.len) return error.InvalidResponse;
        @memcpy(buffer[length .. length + option.value.len], option.value);
        length += option.value.len;
    }
    return buffer[0..length];
}

pub const CoapResponse = struct {
    code: u8,
    payload: []const u8 = &.{},
    allocator: std.mem.Allocator,

    pub fn deinit(self: *CoapResponse) void {
        if (self.payload.len != 0) self.allocator.free(self.payload);
        self.payload = &.{};
    }
};

pub const CoapClient = struct {
    next_mid: u16 = 1,
    next_token: u32 = 1,
    after_seq: u64 = 0,
    seq_seen: bool = false,

    pub fn reset(self: *CoapClient) void {
        self.next_mid = 1;
        self.next_token = 1;
        self.after_seq = 0;
        self.seq_seen = false;
    }

    fn closeReasonError(reason: h.DtlsCloseReason) h.DriverError {
        return switch (reason) {
            .timeout => error.Timeout,
            .peer, .idle, .service_shutdown => error.Offline,
            .transport => error.Transport,
            .overflow => error.InvalidResponse,
        };
    }

    const Received = struct {
        code: u8,
        payload: []const u8,
        content_format: ?u16,
        block2: ?Block2,
    };

    fn awaitResponse(
        self: *CoapClient,
        dtls: h.DtlsTransport,
        session_id: u64,
        allocator: std.mem.Allocator,
        request_mid: u16,
        request_token: []const u8,
        timeout_ms: u32,
    ) h.DriverError!Received {
        // The DTLS IPC service bounds each poll to 50 ms and 8 events. Spend
        // the request's wait budget in bounded slices rather than issuing an
        // invalid long poll, while retaining a hard cap for pathological peers.
        var remaining_ms = timeout_ms;
        var attempts: usize = 0;
        const max_attempts: usize = @min(@as(usize, timeout_ms / 50 + 2), 512);
        while (attempts < max_attempts and remaining_ms > 0) : (attempts += 1) {
            var poll_result: h.DtlsPollResult = .{};
            const wait_ms: u32 = @min(remaining_ms, 50);
            dtls.poll(session_id, self.after_seq, wait_ms, 8, &poll_result) catch |err| {
                return switch (err) {
                    error.Timeout => error.Timeout,
                    error.Cancelled => error.Cancelled,
                    error.OutOfMemory => error.OutOfMemory,
                    else => err,
                };
            };
            if (poll_result.gap_after_seq != null or poll_result.gap_dropped != 0) {
                return error.InvalidResponse;
            }

            for (poll_result.events) |event| {
                if (self.seq_seen and event.seq <= self.after_seq) continue;
                self.seq_seen = true;
                if (event.seq > self.after_seq) self.after_seq = event.seq;
                if (event.payload.len > max_coap_message_bytes) return error.InvalidResponse;
                const raw = try allocator.dupe(u8, event.payload);
                defer allocator.free(raw);
                const message = try parseMessage(raw);

                if (message.msg_type == .reset) return error.InvalidResponse;
                if (message.code == code_empty) {
                    // Empty ACK, or an empty NON/CON keepalive, with no effect.
                    continue;
                }
                if (!std.mem.eql(u8, message.tokenSlice(), request_token)) continue;
                if (message.msg_type == .acknowledgement and message.mid != request_mid) continue;

                if (message.msg_type == .confirmable) {
                    const ack = encodeEmptyAck(message.mid);
                    dtls.send(session_id, &ack, timeout_ms) catch |err| return err;
                }

                const content_format = try contentFormatOf(&message);
                if (isSuccessCode(message.code) and message.payload.len != 0 and
                    content_format != null and content_format.? != content_format_cbor)
                {
                    return error.InvalidResponse;
                }
                const block2 = try block2Of(&message);
                const payload_copy = if (message.payload.len == 0)
                    &.{}
                else
                    try allocator.dupe(u8, message.payload);
                errdefer if (payload_copy.len != 0) allocator.free(payload_copy);
                return .{
                    .code = message.code,
                    .payload = payload_copy,
                    .content_format = content_format,
                    .block2 = block2,
                };
            }

            // Advance only past events actually inspected. `latest_seq` may
            // describe newer entries beyond this poll's max_events window.
            if (poll_result.close_reason) |reason| return closeReasonError(reason);
            remaining_ms -= wait_ms;
        }
        return error.Timeout;
    }

    pub fn request(
        self: *CoapClient,
        dtls: h.DtlsTransport,
        session_id: u64,
        allocator: std.mem.Allocator,
        request_spec: Request,
        timeout_ms: u32,
    ) h.DriverError!CoapResponse {
        if (timeout_ms == 0) return error.Timeout;
        if (request_spec.method != .get and request_spec.block2 != null) return error.InvalidConfig;

        // Samsung correlates the entire Block2 transfer by token, but each
        // confirmable GET needs its own message ID for acknowledgement.
        var token: [4]u8 = undefined;
        std.mem.writeInt(u32, &token, self.next_token, .big);
        self.next_token +%= 1;
        if (self.next_token == 0) self.next_token = 1;
        var current = request_spec;
        current.token = &token;
        var accumulated: std.ArrayList(u8) = .empty;
        defer accumulated.deinit(allocator);

        var first_code: ?u8 = null;
        var expected_num: u32 = 0;
        var expected_szx: ?u3 = null;

        while (expected_num < max_block_blocks) {
            current.mid = self.next_mid;
            self.next_mid +%= 1;
            if (self.next_mid == 0) self.next_mid = 1;

            const encoded = try encodeRequest(allocator, current);
            defer allocator.free(encoded);
            dtls.send(session_id, encoded, timeout_ms) catch |err| return err;

            const received = try self.awaitResponse(
                dtls,
                session_id,
                allocator,
                current.mid,
                current.token,
                timeout_ms,
            );
            if (received.block2 == null or !isSuccessCode(received.code)) {
                errdefer allocator.free(received.payload);
                // Never splice an unnumbered reply into a partial transfer.
                if (expected_num != 0 or received.payload.len > max_block_payload_bytes) return error.InvalidResponse;
                return .{ .code = received.code, .payload = received.payload, .allocator = allocator };
            }
            defer allocator.free(received.payload);
            if (first_code == null) first_code = received.code;

            const block = received.block2.?;
            if (request_spec.method != .get or block.num != expected_num) return error.InvalidResponse;
            const block_size = block.blockSize();
            if (block_size > 1024 or block_size < 16) return error.InvalidResponse;
            if (received.payload.len > block_size) return error.InvalidResponse;
            if (block.more and received.payload.len != block_size) return error.InvalidResponse;
            if (expected_szx) |szx| {
                if (block.szx != szx) return error.InvalidResponse;
            } else {
                expected_szx = block.szx;
            }
            if (accumulated.items.len + received.payload.len > max_block_payload_bytes) return error.InvalidResponse;
            try accumulated.appendSlice(allocator, received.payload);
            if (!block.more) {
                return .{
                    .code = first_code.?,
                    .payload = try accumulated.toOwnedSlice(allocator),
                    .allocator = allocator,
                };
            }
            expected_num += 1;
            current.block2 = .{ .num = expected_num, .szx = block.szx };
        }
        return error.InvalidResponse;
    }
};

// ---------------------------------------------------------------------------
// Strict bounded CBOR

pub const CborPair = struct {
    key: Value,
    value: Value,
};

pub const Value = union(enum) {
    null_value: void,
    boolean: bool,
    integer: i64,
    text: []const u8,
    array: []const Value,
    map: []const CborPair,
};

pub const CborLimits = struct {
    max_depth: usize = 24,
    max_items: usize = 8_192,
    max_collection_items: usize = 2_048,
    max_text_bytes: usize = 16 * 1024,
    max_bytes: usize = 64 * 1024,
};

fn scalarKey(value: Value) bool {
    return switch (value) {
        .null_value, .boolean, .integer, .text => true,
        else => false,
    };
}

fn scalarEql(a: Value, b: Value) bool {
    return switch (a) {
        .null_value => switch (b) {
            .null_value => true,
            else => false,
        },
        .boolean => |av| switch (b) {
            .boolean => |bv| av == bv,
            else => false,
        },
        .integer => |av| switch (b) {
            .integer => |bv| av == bv,
            else => false,
        },
        .text => |av| switch (b) {
            .text => |bv| std.mem.eql(u8, av, bv),
            else => false,
        },
        else => false,
    };
}

fn duplicateScalarKey(pairs: []const CborPair, key: Value) bool {
    for (pairs) |pair| {
        if (scalarEql(pair.key, key)) return true;
    }
    return false;
}

const CborDecoder = struct {
    allocator: std.mem.Allocator,
    input: []const u8,
    index: usize = 0,
    items: usize = 0,
    limits: CborLimits,

    fn readByte(self: *CborDecoder) h.DriverError!u8 {
        if (self.index >= self.input.len) return error.InvalidResponse;
        const byte = self.input[self.index];
        self.index += 1;
        return byte;
    }

    fn readArgument(self: *CborDecoder, additional: u8) h.DriverError!u64 {
        return switch (additional) {
            0...23 => @as(u64, additional),
            24 => @as(u64, try self.readByte()),
            25 => blk: {
                if (self.input.len - self.index < 2) return error.InvalidResponse;
                const value = (@as(u64, self.input[self.index]) << 8) | @as(u64, self.input[self.index + 1]);
                self.index += 2;
                break :blk value;
            },
            26 => blk: {
                if (self.input.len - self.index < 4) return error.InvalidResponse;
                var value: u64 = 0;
                var offset: usize = 0;
                while (offset < 4) : (offset += 1) {
                    value = (value << 8) | @as(u64, self.input[self.index + offset]);
                }
                self.index += 4;
                break :blk value;
            },
            27 => blk: {
                if (self.input.len - self.index < 8) return error.InvalidResponse;
                var value: u64 = 0;
                var offset: usize = 0;
                while (offset < 8) : (offset += 1) {
                    value = (value << 8) | @as(u64, self.input[self.index + offset]);
                }
                self.index += 8;
                break :blk value;
            },
            else => error.InvalidResponse,
        };
    }

    fn decodeCollection(self: *CborDecoder, comptime Item: type, additional: u8, depth: usize) h.DriverError![]const Item {
        const indefinite = additional == 31;
        const length = if (indefinite) 0 else try self.readArgument(additional);
        if (length > self.limits.max_collection_items) return error.InvalidResponse;
        var entries = try std.ArrayList(Item).initCapacity(self.allocator, @intCast(length));
        errdefer entries.deinit(self.allocator);

        while (indefinite or entries.items.len < length) {
            if (indefinite) {
                // Only a complete array item or map pair may precede a break.
                if (self.index == self.input.len) return error.InvalidResponse;
                if (self.input[self.index] == 0xff) {
                    self.index += 1;
                    break;
                }
                if (entries.items.len == self.limits.max_collection_items) return error.InvalidResponse;
            }

            const first = try self.decodeValue(depth + 1);
            if (Item == CborPair) {
                if (!scalarKey(first) or duplicateScalarKey(entries.items, first)) return error.InvalidResponse;
                const value = try self.decodeValue(depth + 1);
                try entries.append(self.allocator, .{ .key = first, .value = value });
            } else {
                try entries.append(self.allocator, first);
            }
        }
        return try entries.toOwnedSlice(self.allocator);
    }

    fn decodeValue(self: *CborDecoder, depth: usize) h.DriverError!Value {
        if (depth > self.limits.max_depth) return error.InvalidResponse;
        self.items += 1;
        if (self.items > self.limits.max_items) return error.InvalidResponse;
        const header = try self.readByte();
        const major: u3 = @intCast(header >> 5);
        const additional: u8 = header & 0x1f;
        return switch (major) {
            0 => {
                const raw = try self.readArgument(additional);
                if (raw > std.math.maxInt(i64)) return error.InvalidResponse;
                return .{ .integer = @intCast(raw) };
            },
            1 => {
                const raw = try self.readArgument(additional);
                if (raw > std.math.maxInt(i64)) return error.InvalidResponse;
                const signed: i128 = -1 - @as(i128, raw);
                if (signed < std.math.minInt(i64)) return error.InvalidResponse;
                return .{ .integer = @intCast(signed) };
            },
            3 => {
                const length_u64 = try self.readArgument(additional);
                if (length_u64 > self.limits.max_text_bytes) return error.InvalidResponse;
                if (length_u64 > self.input.len - self.index) return error.InvalidResponse;
                const length: usize = @intCast(length_u64);
                const text = self.input[self.index .. self.index + length];
                if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidResponse;
                self.index += length;
                return .{ .text = text };
            },
            4 => .{ .array = try self.decodeCollection(Value, additional, depth) },
            5 => .{ .map = try self.decodeCollection(CborPair, additional, depth) },
            7 => {
                return switch (additional) {
                    20 => .{ .boolean = false },
                    21 => .{ .boolean = true },
                    22 => .{ .null_value = {} },
                    else => error.InvalidResponse,
                };
            },
            else => error.InvalidResponse,
        };
    }
};

pub fn cborDecode(allocator: std.mem.Allocator, input: []const u8) h.DriverError!Value {
    const limits: CborLimits = .{};
    if (input.len == 0 or input.len > limits.max_bytes) return error.InvalidResponse;
    var decoder = CborDecoder{
        .allocator = allocator,
        .input = input,
        .limits = limits,
    };
    const value = try decoder.decodeValue(0);
    if (decoder.index != input.len) return error.InvalidResponse;
    return value;
}

const CborEncoder = struct {
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    items: usize = 0,
    limits: CborLimits,

    fn appendByte(self: *CborEncoder, byte: u8) h.DriverError!void {
        if (self.out.items.len >= self.limits.max_bytes) return error.InvalidConfig;
        try self.out.append(self.allocator, byte);
    }

    fn appendSlice(self: *CborEncoder, slice: []const u8) h.DriverError!void {
        if (slice.len > self.limits.max_bytes - self.out.items.len) return error.InvalidConfig;
        try self.out.appendSlice(self.allocator, slice);
    }

    fn appendHeader(self: *CborEncoder, major: u3, argument: u64) h.DriverError!void {
        const base: u8 = @as(u8, major) << 5;
        if (argument < 24) {
            try self.appendByte(base | @as(u8, @intCast(argument)));
        } else if (argument <= 0xff) {
            try self.appendByte(base | 24);
            try self.appendByte(@intCast(argument));
        } else if (argument <= 0xffff) {
            try self.appendByte(base | 25);
            try self.appendByte(@intCast(argument >> 8));
            try self.appendByte(@intCast(argument & 0xff));
        } else if (argument <= 0xffffffff) {
            try self.appendByte(base | 26);
            try self.appendByte(@intCast((argument >> 24) & 0xff));
            try self.appendByte(@intCast((argument >> 16) & 0xff));
            try self.appendByte(@intCast((argument >> 8) & 0xff));
            try self.appendByte(@intCast(argument & 0xff));
        } else {
            try self.appendByte(base | 27);
            var shift: u6 = 56;
            while (true) {
                try self.appendByte(@intCast((argument >> shift) & 0xff));
                if (shift == 0) break;
                shift -= 8;
            }
        }
    }

    fn encodeValue(self: *CborEncoder, value: Value, depth: usize) h.DriverError!void {
        if (depth > self.limits.max_depth) return error.InvalidConfig;
        self.items += 1;
        if (self.items > self.limits.max_items) return error.InvalidConfig;
        switch (value) {
            .null_value => try self.appendByte(0xf6),
            .boolean => |flag| try self.appendByte(if (flag) 0xf5 else 0xf4),
            .integer => |integer| {
                if (integer >= 0) {
                    try self.appendHeader(0, @intCast(integer));
                } else {
                    const magnitude: u128 = @intCast(@as(i128, -1) - @as(i128, integer));
                    if (magnitude > std.math.maxInt(u64)) return error.InvalidConfig;
                    try self.appendHeader(1, @intCast(magnitude));
                }
            },
            .text => |text| {
                if (text.len > self.limits.max_text_bytes) return error.InvalidConfig;
                if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidConfig;
                try self.appendHeader(3, @intCast(text.len));
                try self.appendSlice(text);
            },
            .array => |items| {
                if (items.len > self.limits.max_collection_items) return error.InvalidConfig;
                try self.appendHeader(4, @intCast(items.len));
                for (items) |item| try self.encodeValue(item, depth + 1);
            },
            .map => |pairs| {
                if (pairs.len > self.limits.max_collection_items) return error.InvalidConfig;
                try self.appendHeader(5, @intCast(pairs.len));
                for (pairs, 0..) |pair, pair_index| {
                    if (!scalarKey(pair.key)) return error.InvalidConfig;
                    if (duplicateScalarKey(pairs[0..pair_index], pair.key)) return error.InvalidConfig;
                    try self.encodeValue(pair.key, depth + 1);
                    try self.encodeValue(pair.value, depth + 1);
                }
            },
        }
    }
};

pub fn cborEncode(allocator: std.mem.Allocator, value: Value) h.DriverError![]u8 {
    const limits: CborLimits = .{};
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var encoder = CborEncoder{
        .allocator = allocator,
        .out = &out,
        .limits = limits,
    };
    try encoder.encodeValue(value, 0);
    return out.toOwnedSlice(allocator);
}

pub fn cborMapGet(map: []const CborPair, key: []const u8) ?Value {
    for (map) |pair| {
        switch (pair.key) {
            .text => |text| if (std.mem.eql(u8, text, key)) return pair.value,
            else => {},
        }
    }
    return null;
}

fn cborMapGetText(map: []const CborPair, key: []const u8) ?[]const u8 {
    const value = cborMapGet(map, key) orelse return null;
    return switch (value) {
        .text => |text| text,
        else => null,
    };
}

// ---------------------------------------------------------------------------
// SmartThings resource mapping

pub const MachineState = enum {
    off,
    ready,
    delayed,
    running,
    paused,
    finished,
    machine_error,

    pub fn symbol(self: MachineState) []const u8 {
        return switch (self) {
            .off => "off",
            .ready => "ready",
            .delayed => "delayed",
            .running => "running",
            .paused => "paused",
            .finished => "finished",
            .machine_error => "error",
        };
    }
};

pub const ResourceData = struct {
    operational_present: bool = false,
    state: ?MachineState = null,
    remaining_seconds: ?i64 = null,

    cumulative_wh: ?i64 = null,
    instantaneous_w: ?i64 = null,

    remote_enabled: ?bool = null,

    power_present: bool = false,
    power_on: ?bool = null,

    wrinkle_present: bool = false,
    wrinkle_on: ?bool = null,

    sanitize_value_present: bool = false,
    sanitize_supported: bool = false,
    sanitize_on: ?bool = null,

    setinfo_present: bool = false,
    power_onoff_setting: ?bool = null,
    without_sc: ?bool = null,
};

pub const Seen = struct {
    operational: bool = false,
    energy: bool = false,
    remote: bool = false,
    power: bool = false,
    washer: bool = false,
    sanitize: bool = false,
    setinfo: bool = false,
    power_switch: ?bool = null,

    pub fn has(self: *const Seen, path: []const u8) bool {
        if (std.mem.eql(u8, path, path_operational)) return self.operational;
        if (std.mem.eql(u8, path, path_energy)) return self.energy;
        if (std.mem.eql(u8, path, path_remote)) return self.remote;
        if (std.mem.eql(u8, path, path_power)) return self.power;
        if (std.mem.eql(u8, path, path_washer)) return self.washer;
        if (std.mem.eql(u8, path, path_sanitize)) return self.sanitize;
        if (std.mem.eql(u8, path, path_setinfo)) return self.setinfo;
        return false;
    }

    fn mark(self: *Seen, path: []const u8) h.DriverError!void {
        if (std.mem.eql(u8, path, path_operational)) {
            if (self.operational) return error.InvalidResponse;
            self.operational = true;
        } else if (std.mem.eql(u8, path, path_energy)) {
            if (self.energy) return error.InvalidResponse;
            self.energy = true;
        } else if (std.mem.eql(u8, path, path_remote)) {
            if (self.remote) return error.InvalidResponse;
            self.remote = true;
        } else if (std.mem.eql(u8, path, path_power)) {
            if (self.power) return error.InvalidResponse;
            self.power = true;
        } else if (std.mem.eql(u8, path, path_washer)) {
            if (self.washer) return error.InvalidResponse;
            self.washer = true;
        } else if (std.mem.eql(u8, path, path_sanitize)) {
            if (self.sanitize) return error.InvalidResponse;
            self.sanitize = true;
        } else if (std.mem.eql(u8, path, path_setinfo)) {
            if (self.setinfo) return error.InvalidResponse;
            self.setinfo = true;
        } else {
            return error.InvalidResponse;
        }
    }
};

pub const Snapshot = struct {
    data: ResourceData = .{},
    seen: Seen = .{},

    pub fn capabilityPresent(self: *const Snapshot, kind: h.Kind) bool {
        return switch (kind) {
            .machine_state, .machine_action => self.data.operational_present and self.data.state != null,
            .remaining_time => self.data.remaining_seconds != null,
            .energy => self.data.cumulative_wh != null,
            .power_draw => self.data.instantaneous_w != null,
            .machine_remote_control => self.data.remote_enabled != null,
            .power => self.data.power_present and
                self.data.power_onoff_setting != null and
                self.data.power_onoff_setting.?,
            .wrinkle_prevention => self.data.wrinkle_present and self.data.wrinkle_on != null,
            .sanitize => self.data.sanitize_value_present and
                self.data.sanitize_on != null and
                self.data.sanitize_supported,
            else => false,
        };
    }
};

fn parseState(text: []const u8) ?MachineState {
    if (std.ascii.eqlIgnoreCase(text, "ready") or
        std.ascii.eqlIgnoreCase(text, "end") or
        std.ascii.eqlIgnoreCase(text, "stop")) return .ready;
    if (std.ascii.eqlIgnoreCase(text, "run") or std.ascii.eqlIgnoreCase(text, "running")) return .running;
    if (std.ascii.eqlIgnoreCase(text, "pause") or std.ascii.eqlIgnoreCase(text, "paused")) return .paused;
    if (std.ascii.eqlIgnoreCase(text, "delay") or std.ascii.eqlIgnoreCase(text, "delayed")) return .delayed;
    if (std.ascii.eqlIgnoreCase(text, "off")) return .off;
    if (std.ascii.eqlIgnoreCase(text, "finish") or std.ascii.eqlIgnoreCase(text, "finished")) return .finished;
    if (std.ascii.eqlIgnoreCase(text, "error")) return .machine_error;
    return null;
}

fn isIdleOrFinish(text: []const u8) bool {
    return std.ascii.eqlIgnoreCase(text, "idle") or
        std.ascii.eqlIgnoreCase(text, "finish") or
        std.ascii.eqlIgnoreCase(text, "finished");
}

fn parseDigits(text: []const u8, max_digits: usize) ?u64 {
    if (text.len == 0 or text.len > max_digits) return null;
    var value: u64 = 0;
    for (text) |character| {
        if (character < '0' or character > '9') return null;
        value = value * 10 + @as(u64, character - '0');
        if (value > 1_000_000_000) return null;
    }
    return value;
}

fn parseRemainingTime(text: []const u8) ?i64 {
    if (isIdleOrFinish(text)) return 0;
    if (text.len < 5 or text.len > 16) return null;
    var parts: [3][]const u8 = undefined;
    var part_count: usize = 0;
    var start: usize = 0;
    var index: usize = 0;
    while (index < text.len) : (index += 1) {
        if (text[index] != ':') continue;
        if (part_count >= 2) return null;
        parts[part_count] = text[start..index];
        part_count += 1;
        start = index + 1;
    }
    parts[part_count] = text[start..];
    part_count += 1;
    if (part_count != 3) return null;
    const hours = parseDigits(parts[0], 5) orelse return null;
    const minutes = parseDigits(parts[1], 2) orelse return null;
    const seconds = parseDigits(parts[2], 2) orelse return null;
    if (minutes > 59 or seconds > 59) return null;
    if (hours > 8760) return null;
    const total = hours * 3600 + minutes * 60 + seconds;
    if (total > 31_536_000) return null;
    return @intCast(total);
}

fn parseScaledNumber(text: []const u8, scale: i64) ?i64 {
    if (text.len == 0 or text.len > 32) return null;
    var index: usize = 0;
    var negative = false;
    if (text[0] == '-' or text[0] == '+') {
        negative = text[0] == '-';
        index = 1;
    }
    if (index >= text.len) return null;

    var integer_part: i128 = 0;
    var fraction_part: i128 = 0;
    var integer_digits: usize = 0;
    var fraction_digits: usize = 0;
    var seen_dot = false;
    var seen_digit = false;
    while (index < text.len) : (index += 1) {
        const character = text[index];
        if (character == '.') {
            if (seen_dot) return null;
            seen_dot = true;
            continue;
        }
        if (character < '0' or character > '9') return null;
        seen_digit = true;
        if (!seen_dot) {
            if (integer_digits >= 12) return null;
            integer_part = integer_part * 10 + @as(i128, character - '0');
            integer_digits += 1;
        } else {
            if (fraction_digits >= 6) return null;
            fraction_part = fraction_part * 10 + @as(i128, character - '0');
            fraction_digits += 1;
        }
    }
    if (!seen_digit) return null;

    var denominator: i128 = 1;
    var digit_index: usize = 0;
    while (digit_index < fraction_digits) : (digit_index += 1) denominator *= 10;
    const numerator = (integer_part * denominator + fraction_part) * @as(i128, scale);
    const quotient = @divTrunc(numerator, denominator);
    const remainder = @rem(numerator, denominator);
    var rounded = quotient;
    if (remainder * 2 >= denominator) rounded += 1;
    if (negative) rounded = -rounded;
    if (rounded < @as(i128, std.math.minInt(i64)) or rounded > @as(i128, std.math.maxInt(i64))) return null;
    return @intCast(rounded);
}

fn convertCumulative(value_text: []const u8, unit_text: []const u8) ?i64 {
    const scale: i64 = if (std.ascii.eqlIgnoreCase(unit_text, "Wh"))
        1
    else if (std.ascii.eqlIgnoreCase(unit_text, "kWh"))
        1_000
    else
        return null;
    const watt_hours = parseScaledNumber(value_text, scale) orelse return null;
    if (watt_hours < 0 or watt_hours > 1_000_000_000_000) return null;
    return watt_hours;
}

fn convertInstantaneous(value_text: []const u8, unit_text: []const u8) ?i64 {
    const raw = parseScaledNumber(value_text, 1) orelse return null;
    if (raw == -500 or raw == 65278) return null;
    const scale: i64 = if (std.ascii.eqlIgnoreCase(unit_text, "W"))
        1
    else if (std.ascii.eqlIgnoreCase(unit_text, "kW"))
        1_000
    else
        return null;
    const watts = parseScaledNumber(value_text, scale) orelse return null;
    if (watts < 0 or watts > 100_000) return null;
    return watts;
}

fn parseStrictBool(value: Value) ?bool {
    return switch (value) {
        .boolean => |flag| flag,
        .text => |text| if (std.ascii.eqlIgnoreCase(text, "true"))
            true
        else if (std.ascii.eqlIgnoreCase(text, "false"))
            false
        else
            null,
        else => null,
    };
}

fn parseOnOff(value: Value) ?bool {
    return switch (value) {
        .text => |text| if (std.ascii.eqlIgnoreCase(text, "on"))
            true
        else if (std.ascii.eqlIgnoreCase(text, "off"))
            false
        else
            null,
        else => null,
    };
}

fn parseSupportedSanitize(value: Value) bool {
    const items = switch (value) {
        .array => |array| array,
        else => return false,
    };
    var has_on = false;
    var has_off = false;
    for (items) |item| {
        switch (item) {
            .text => |text| {
                if (std.ascii.eqlIgnoreCase(text, "on")) has_on = true;
                if (std.ascii.eqlIgnoreCase(text, "off")) has_off = true;
            },
            else => {},
        }
    }
    return has_on and has_off;
}

fn applyResourceFields(path: []const u8, map: []const CborPair, data: *ResourceData) void {
    if (std.mem.eql(u8, path, path_operational)) {
        data.operational_present = true;
        var raw_state: ?[]const u8 = null;
        if (cborMapGetText(map, key_state)) |state_text| {
            raw_state = state_text;
            data.state = parseState(state_text);
        }
        const idle_or_finish = if (raw_state) |state_text| isIdleOrFinish(state_text) else false;
        if (idle_or_finish or (data.state != null and data.state.? == .finished)) {
            data.remaining_seconds = 0;
        } else if (cborMapGetText(map, key_remaining)) |remaining_text| {
            data.remaining_seconds = parseRemainingTime(remaining_text);
        }
    } else if (std.mem.eql(u8, path, path_energy)) {
        if (cborMapGetText(map, key_cumulative)) |cumulative| {
            if (cborMapGetText(map, key_cumulative_unit)) |unit| {
                data.cumulative_wh = convertCumulative(cumulative, unit);
            }
        }
        if (cborMapGetText(map, key_instantaneous)) |instantaneous| {
            if (cborMapGetText(map, key_instantaneous_unit)) |instantaneous_unit| {
                data.instantaneous_w = convertInstantaneous(instantaneous, instantaneous_unit);
            }
        }
    } else if (std.mem.eql(u8, path, path_remote)) {
        if (cborMapGet(map, key_remote)) |value| {
            data.remote_enabled = parseStrictBool(value);
        }
    } else if (std.mem.eql(u8, path, path_power)) {
        data.power_present = true;
        if (cborMapGet(map, key_power)) |value| {
            data.power_on = parseOnOff(value);
        }
    } else if (std.mem.eql(u8, path, path_washer)) {
        if (cborMapGet(map, key_wrinkle)) |value| {
            if (parseOnOff(value)) |flag| {
                data.wrinkle_on = flag;
                data.wrinkle_present = true;
            }
        }
    } else if (std.mem.eql(u8, path, path_sanitize)) {
        if (cborMapGet(map, key_sanitize)) |value| {
            if (parseOnOff(value)) |flag| {
                data.sanitize_on = flag;
                data.sanitize_value_present = true;
            }
        }
        if (cborMapGet(map, key_supported_sanitize)) |value| {
            data.sanitize_supported = parseSupportedSanitize(value);
        }
    } else if (std.mem.eql(u8, path, path_setinfo)) {
        data.setinfo_present = true;
        if (cborMapGet(map, key_power_onoff)) |value| {
            data.power_onoff_setting = parseStrictBool(value);
        }
        if (cborMapGet(map, key_without_sc)) |value| {
            data.without_sc = parseStrictBool(value);
        }
    }
}

fn isLeafPath(path: []const u8) bool {
    for (leaf_paths) |known| {
        if (std.mem.eql(u8, known, path)) return true;
    }
    return false;
}

fn collectionEntries(value: Value) h.DriverError![]const Value {
    return switch (value) {
        .array => |entries| entries,
        .map => |map| blk: {
            if (map.len == 0) break :blk &.{};
            if (cborMapGet(map, "links")) |links| {
                break :blk switch (links) {
                    .array => |entries| entries,
                    else => return error.InvalidResponse,
                };
            }
            if (cborMapGet(map, "device0")) |entries_value| {
                break :blk switch (entries_value) {
                    .array => |entries| entries,
                    else => return error.InvalidResponse,
                };
            }
            return error.InvalidResponse;
        },
        else => error.InvalidResponse,
    };
}

fn unwrapRep(map: []const CborPair) h.DriverError![]const CborPair {
    if (cborMapGet(map, "rep")) |rep_value| {
        return switch (rep_value) {
            .map => |rep| rep,
            else => error.InvalidResponse,
        };
    }
    return map;
}

fn applyCollectionEntry(entry: Value, snapshot: *Snapshot) h.DriverError!void {
    const map = switch (entry) {
        .map => |value| value,
        else => return error.InvalidResponse,
    };
    const href_value = cborMapGet(map, "href") orelse return;
    const href = switch (href_value) {
        .text => |text| text,
        else => return error.InvalidResponse,
    };
    if (std.mem.eql(u8, href, path_power0)) {
        if (snapshot.seen.power_switch != null) return error.InvalidResponse;
        snapshot.seen.power_switch = true;
        return;
    }
    if (!isLeafPath(href)) return;
    const rep = if (cborMapGet(map, "rep")) |rep_value|
        switch (rep_value) {
            .map => |value| value,
            else => return error.InvalidResponse,
        }
    else
        map;
    try snapshot.seen.mark(href);
    applyResourceFields(href, rep, &snapshot.data);
}

pub fn parseCollectionPayload(allocator: std.mem.Allocator, payload: []const u8) h.DriverError!Snapshot {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const value = try cborDecode(arena_state.allocator(), payload);
    const entries = try collectionEntries(value);
    if (entries.len > 512) return error.InvalidResponse;
    var snapshot: Snapshot = .{};
    for (entries) |entry| try applyCollectionEntry(entry, &snapshot);
    return snapshot;
}

pub fn applyLeafPayload(
    allocator: std.mem.Allocator,
    path: []const u8,
    payload: []const u8,
    snapshot: *Snapshot,
) h.DriverError!void {
    if (!isLeafPath(path)) return error.InvalidResponse;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const value = try cborDecode(arena_state.allocator(), payload);
    const map = switch (value) {
        .map => |value_map| value_map,
        else => return error.InvalidResponse,
    };
    const rep = try unwrapRep(map);
    try snapshot.seen.mark(path);
    applyResourceFields(path, rep, &snapshot.data);
}

pub fn parseDi(allocator: std.mem.Allocator, payload: []const u8) h.DriverError![]const u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const value = try cborDecode(arena_state.allocator(), payload);
    const map = switch (value) {
        .map => |map_value| map_value,
        else => return error.InvalidResponse,
    };
    const di_value = cborMapGet(map, "di") orelse return error.InvalidResponse;
    const di = switch (di_value) {
        .text => |text| text,
        else => return error.InvalidResponse,
    };
    if (!validDi(di)) return error.InvalidResponse;
    return di;
}

// ---------------------------------------------------------------------------
// Write payloads and guards

pub fn encodeStateWrite(allocator: std.mem.Allocator, state: []const u8) h.DriverError![]u8 {
    const pairs = [_]CborPair{.{ .key = .{ .text = key_state }, .value = .{ .text = state } }};
    return cborEncode(allocator, .{ .map = &pairs });
}

pub fn encodePowerSwitchWrite(allocator: std.mem.Allocator, on: bool) h.DriverError![]u8 {
    const pairs = [_]CborPair{.{ .key = .{ .text = "value" }, .value = .{ .boolean = on } }};
    return cborEncode(allocator, .{ .map = &pairs });
}

pub fn encodePowerVendorWrite(allocator: std.mem.Allocator, on: bool) h.DriverError![]u8 {
    const pairs = [_]CborPair{.{ .key = .{ .text = key_power }, .value = .{ .text = if (on) "On" else "Off" } }};
    return cborEncode(allocator, .{ .map = &pairs });
}

pub fn encodeWrinkleWrite(allocator: std.mem.Allocator, on: bool) h.DriverError![]u8 {
    const pairs = [_]CborPair{.{ .key = .{ .text = key_wrinkle }, .value = .{ .text = if (on) "On" else "Off" } }};
    return cborEncode(allocator, .{ .map = &pairs });
}

pub fn encodeSanitizeWrite(allocator: std.mem.Allocator, on: bool) h.DriverError![]u8 {
    const pairs = [_]CborPair{.{ .key = .{ .text = key_sanitize }, .value = .{ .text = if (on) "On" else "Off" } }};
    return cborEncode(allocator, .{ .map = &pairs });
}

pub fn actionTarget(action: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, action, "start")) return "Run";
    if (std.mem.eql(u8, action, "pause")) return "Pause";
    if (std.mem.eql(u8, action, "stop")) return "Ready";
    return null;
}

pub fn machineActionAllowed(action: []const u8, state: MachineState, remote_enabled: bool) bool {
    if (!remote_enabled) return false;
    if (std.mem.eql(u8, action, "start")) return state == .ready;
    if (std.mem.eql(u8, action, "pause")) return state == .running;
    if (std.mem.eql(u8, action, "stop")) {
        return state == .running or state == .paused or state == .delayed;
    }
    return false;
}

test "CoAP request options, tokens, MIDs and empty ACKs round trip" {
    const token = [_]u8{ 1, 2, 3, 4 };
    const encoded = try encodeRequest(std.testing.allocator, .{
        .method = .get,
        .path = "/oic/d",
        .query = "if=oic.if.b&x=1",
        .token = &token,
        .mid = 0x1234,
        .accept = content_format_cbor,
    });
    defer std.testing.allocator.free(encoded);
    const message = try parseMessage(encoded);
    try std.testing.expectEqual(CoapType.confirmable, message.msg_type);
    try std.testing.expectEqual(code_get, message.code);
    try std.testing.expectEqual(@as(u16, 0x1234), message.mid);
    try std.testing.expectEqualSlices(u8, &token, message.tokenSlice());
    var path_buffer: [128]u8 = undefined;
    try std.testing.expectEqualStrings("/oic/d", try pathFromMessage(&message, &path_buffer));
    var query_buffer: [128]u8 = undefined;
    try std.testing.expectEqualStrings("if=oic.if.b&x=1", try queryFromMessage(&message, &query_buffer));
    try std.testing.expectEqual(@as(?u16, 60), try acceptOf(&message));
    try std.testing.expect((try contentFormatOf(&message)) == null);

    const body = [_]u8{0xa0};
    const post = try encodeRequest(std.testing.allocator, .{
        .method = .post,
        .path = path_power0,
        .token = &token,
        .mid = 7,
        .content_format = content_format_cbor,
        .payload = &body,
    });
    defer std.testing.allocator.free(post);
    const post_message = try parseMessage(post);
    try std.testing.expectEqual(code_post, post_message.code);
    try std.testing.expectEqual(@as(?u16, 60), try contentFormatOf(&post_message));
    try std.testing.expectEqualSlices(u8, &body, post_message.payload);

    const ack = encodeEmptyAck(0x1234);
    const ack_message = try parseMessage(&ack);
    try std.testing.expectEqual(CoapType.acknowledgement, ack_message.msg_type);
    try std.testing.expectEqual(code_empty, ack_message.code);
    try std.testing.expectEqual(@as(usize, 0), ack_message.token_len);
}

test "CBOR round trips supported values and rejects duplicate or malformed input" {
    const nested = [_]Value{
        .{ .integer = -5 },
        .{ .boolean = true },
        .{ .null_value = {} },
    };
    const pairs = [_]CborPair{
        .{ .key = .{ .text = "integer" }, .value = .{ .integer = 42 } },
        .{ .key = .{ .text = "array" }, .value = .{ .array = &nested } },
        .{ .key = .{ .text = "text" }, .value = .{ .text = "synthetic" } },
    };
    const encoded = try cborEncode(std.testing.allocator, .{ .map = &pairs });
    defer std.testing.allocator.free(encoded);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const decoded = try cborDecode(arena_state.allocator(), encoded);
    const map = switch (decoded) {
        .map => |value| value,
        else => return error.InvalidResponse,
    };
    try std.testing.expectEqual(@as(i64, 42), cborMapGet(map, "integer").?.integer);
    try std.testing.expectEqual(@as(usize, 3), cborMapGet(map, "array").?.array.len);
    try std.testing.expectEqualStrings("synthetic", cborMapGet(map, "text").?.text);

    const duplicate = [_]CborPair{
        .{ .key = .{ .text = "x" }, .value = .{ .integer = 1 } },
        .{ .key = .{ .text = "x" }, .value = .{ .integer = 2 } },
    };
    try std.testing.expectError(error.InvalidConfig, cborEncode(std.testing.allocator, .{ .map = &duplicate }));
    const duplicate_wire = [_]u8{ 0xa2, 0x61, 'x', 0x01, 0x61, 'x', 0x02 };
    try std.testing.expectError(error.InvalidResponse, cborDecode(arena_state.allocator(), &duplicate_wire));
    const malformed = [_]u8{ 0xa1, 0x61, 'x' };
    try std.testing.expectError(error.InvalidResponse, cborDecode(arena_state.allocator(), &malformed));
    const trailing = [_]u8{ 0x01, 0x00 };
    try std.testing.expectError(error.InvalidResponse, cborDecode(arena_state.allocator(), &trailing));
    const byte_string = [_]u8{ 0x41, 0x00 };
    try std.testing.expectError(error.InvalidResponse, cborDecode(arena_state.allocator(), &byte_string));
    const floating = [_]u8{ 0xf9, 0x00, 0x00 };
    try std.testing.expectError(error.InvalidResponse, cborDecode(arena_state.allocator(), &floating));
}

test "indefinite OCF collections and leaf maps expose the same operational state" {
    const rep = "\xbf\x76" ++ key_state ++ "\x63Run\x78\x1e" ++ key_remaining ++ "\x6800:37:00\xff";
    const collection = "\x9f\xbf\x64href\x77" ++ path_operational ++ "\x63rep" ++ rep ++ "\xff\xff";
    const snapshot = try parseCollectionPayload(std.testing.allocator, collection);
    try std.testing.expectEqual(MachineState.running, snapshot.data.state.?);
    try std.testing.expectEqual(@as(i64, 2220), snapshot.data.remaining_seconds.?);

    var leaf: Snapshot = .{};
    try applyLeafPayload(std.testing.allocator, path_operational, rep, &leaf);
    try std.testing.expectEqualDeep(snapshot, leaf);
}

test "CBOR breaks only terminate complete indefinite collections" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{
        "\xff", // No enclosing container.
        "\x81\xff", // Definite array.
        "\xa1\x61k\xff", // Definite map.
        "\x9f\x01", // Missing break.
        "\xbf\x61k\xff", // Missing map value.
        "\xbf\x61k\x9f\x01\xff", // Inner break cannot close both containers.
        "\x9f\xbf\xff\xff\xff", // Trailing break.
        "\xbf\x61k\x01\x61k\x02\xff", // Duplicate key.
        "\xbf\x80\x01\xff", // Non-scalar key.
        "\xbf\x61k\x61\xff\xff", // Invalid UTF-8 within a text string.
        "\x7f\x61a\xff", // Chunked text is not a borrowed string.
    }) |wire| {
        try std.testing.expectError(error.InvalidResponse, cborDecode(arena.allocator(), wire));
    }
}

test "indefinite CBOR enforces collection, depth and total item limits" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const limits: CborLimits = .{ .max_collection_items = 2, .max_depth = 2, .max_items = 7 };
    const pair_map = "\xbf\x01\x02\x03\x04\xff";
    var decoder: CborDecoder = .{
        .allocator = arena.allocator(),
        .input = "\x9f" ++ pair_map ++ "\x02\xff",
        .limits = limits,
    };
    const value = try decoder.decodeValue(0);
    try std.testing.expectEqual(@as(i64, 4), value.array[0].map[1].value.integer);
    try std.testing.expectEqual(decoder.input.len, decoder.index);

    for ([_][]const u8{
        "\x9f\x01\x02\x03\xff",
        "\xbf\x01\x02\x03\x04\x05\x06\xff",
        "\x9f\x9f\x9f\x01\xff\xff\xff",
        "\x9f" ++ pair_map ++ "\x9f\x01\xff\xff",
    }) |wire| {
        var over: CborDecoder = .{ .allocator = arena.allocator(), .input = wire, .limits = limits };
        try std.testing.expectError(error.InvalidResponse, over.decodeValue(0));
    }
}

test "SmartThings collection mapping handles units, sentinels and supported options" {
    const operational_rep = [_]CborPair{
        .{ .key = .{ .text = key_state }, .value = .{ .text = "Ready" } },
        .{ .key = .{ .text = key_remaining }, .value = .{ .text = "00:39:00" } },
    };
    const operational_entry = [_]CborPair{
        .{ .key = .{ .text = "href" }, .value = .{ .text = path_operational } },
        .{ .key = .{ .text = "rep" }, .value = .{ .map = &operational_rep } },
    };
    const energy_rep = [_]CborPair{
        .{ .key = .{ .text = key_instantaneous }, .value = .{ .text = "-500" } },
        .{ .key = .{ .text = key_instantaneous_unit }, .value = .{ .text = "W" } },
        .{ .key = .{ .text = key_cumulative }, .value = .{ .text = "63.6" } },
        .{ .key = .{ .text = key_cumulative_unit }, .value = .{ .text = "kWh" } },
    };
    const energy_entry = [_]CborPair{
        .{ .key = .{ .text = "href" }, .value = .{ .text = path_energy } },
        .{ .key = .{ .text = "rep" }, .value = .{ .map = &energy_rep } },
    };
    const remote_rep = [_]CborPair{.{ .key = .{ .text = key_remote }, .value = .{ .text = "false" } }};
    const remote_entry = [_]CborPair{
        .{ .key = .{ .text = "href" }, .value = .{ .text = path_remote } },
        .{ .key = .{ .text = "rep" }, .value = .{ .map = &remote_rep } },
    };
    const power_rep = [_]CborPair{.{ .key = .{ .text = key_power }, .value = .{ .text = "Off" } }};
    const power_entry = [_]CborPair{
        .{ .key = .{ .text = "href" }, .value = .{ .text = path_power } },
        .{ .key = .{ .text = "rep" }, .value = .{ .map = &power_rep } },
    };
    const wrinkle_rep = [_]CborPair{.{ .key = .{ .text = key_wrinkle }, .value = .{ .text = "Off" } }};
    const wrinkle_entry = [_]CborPair{
        .{ .key = .{ .text = "href" }, .value = .{ .text = path_washer } },
        .{ .key = .{ .text = "rep" }, .value = .{ .map = &wrinkle_rep } },
    };
    const supported = [_]Value{ .{ .text = "On" }, .{ .text = "Off" } };
    const sanitize_rep = [_]CborPair{
        .{ .key = .{ .text = key_sanitize }, .value = .{ .text = "Off" } },
        .{ .key = .{ .text = key_supported_sanitize }, .value = .{ .array = &supported } },
    };
    const sanitize_entry = [_]CborPair{
        .{ .key = .{ .text = "href" }, .value = .{ .text = path_sanitize } },
        .{ .key = .{ .text = "rep" }, .value = .{ .map = &sanitize_rep } },
    };
    const setinfo_rep = [_]CborPair{
        .{ .key = .{ .text = key_power_onoff }, .value = .{ .text = "true" } },
        .{ .key = .{ .text = key_without_sc }, .value = .{ .text = "false" } },
    };
    const setinfo_entry = [_]CborPair{
        .{ .key = .{ .text = "href" }, .value = .{ .text = path_setinfo } },
        .{ .key = .{ .text = "rep" }, .value = .{ .map = &setinfo_rep } },
    };
    const entries = [_]Value{
        .{ .map = &operational_entry },
        .{ .map = &energy_entry },
        .{ .map = &remote_entry },
        .{ .map = &power_entry },
        .{ .map = &wrinkle_entry },
        .{ .map = &sanitize_entry },
        .{ .map = &setinfo_entry },
    };
    const payload = try cborEncode(std.testing.allocator, .{ .array = &entries });
    defer std.testing.allocator.free(payload);
    const snapshot = try parseCollectionPayload(std.testing.allocator, payload);
    try std.testing.expectEqual(MachineState.ready, snapshot.data.state.?);
    try std.testing.expectEqual(@as(i64, 2340), snapshot.data.remaining_seconds.?);
    try std.testing.expectEqual(@as(i64, 63600), snapshot.data.cumulative_wh.?);
    try std.testing.expect(snapshot.data.instantaneous_w == null);
    try std.testing.expectEqual(false, snapshot.data.remote_enabled.?);
    try std.testing.expectEqual(false, snapshot.data.power_on.?);
    try std.testing.expectEqual(false, snapshot.data.wrinkle_on.?);
    try std.testing.expect(snapshot.data.sanitize_supported);
    try std.testing.expect(snapshot.capabilityPresent(.power));
    try std.testing.expect(snapshot.capabilityPresent(.sanitize));
    try std.testing.expect(!snapshot.capabilityPresent(.power_draw));

    const unknown_rep = [_]CborPair{
        .{ .key = .{ .text = key_state }, .value = .{ .text = "Mystery" } },
        .{ .key = .{ .text = key_remaining }, .value = .{ .text = "not-a-time" } },
    };
    const unknown_payload = try cborEncode(std.testing.allocator, .{ .map = &unknown_rep });
    defer std.testing.allocator.free(unknown_payload);
    var unknown: Snapshot = .{};
    try applyLeafPayload(std.testing.allocator, path_operational, unknown_payload, &unknown);
    try std.testing.expect(unknown.data.state == null);
    try std.testing.expect(unknown.data.remaining_seconds == null);
}
