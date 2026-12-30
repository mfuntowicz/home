//! Sanitized SmartThings resource captures and deterministic DTLS/CoAP fakes.
//! Every device identifier, serial and credential is synthetic. No network or
//! filesystem access occurs in this module.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const host = "192.0.2.61";
pub const port: u16 = codec.default_port;
pub const air_dresser_di = "synthetic-airdresser-tp2-0001";
pub const washer_di = "synthetic-washer-0002";
pub const other_di = "synthetic-other-device-0003";

pub const certificate_pem =
    "-----BEGIN CERTIFICATE-----\n" ++
    "U1lOVEhFVElDLUNFUlRJRklDQVRFCg==\n" ++
    "-----END CERTIFICATE-----\n";
pub const private_key_pem =
    "-----BEGIN " ++ "PRIVATE KEY-----\n" ++
    "U1lOVEhFVElDLVBJVkFURS1LRVkK\n" ++
    "-----END " ++ "PRIVATE KEY-----\n";
pub const combined_pem = certificate_pem ++ private_key_pem;

/// A compact, sanitized AirDresser TP2-like `/device/0` capture. The resource
/// shape mirrors the vendor collection while all model/serial identifiers are
/// synthetic. The instantaneous power sentinel is intentional.
pub const air_dresser_capture_json =
    \\{"device0":[
    \\ {"rt":["x.com.samsung.devcol","oic.wk.col"],"if":["oic.if.baseline","oic.if.ll","oic.if.b"]},
    \\ {"href":"/information/vs/0","rep":{"x.com.samsung.da.modelNum":"SMT_DF_TP2_SYNTHETIC","x.com.samsung.da.description":"SMT_AirDresser_TP2","x.com.samsung.da.serialNum":"SYNTHETIC_SERIAL"}},
    \\ {"href":"/operational/state/vs/0","rep":{"x.com.samsung.da.state":"Ready","x.com.samsung.da.remainingTime":"00:39:00","x.com.samsung.da.progress":"None","x.com.samsung.da.supportedProgress":["None","Steaming","Drying","Finish"]}},
    \\ {"href":"/energy/consumption/vs/0","rep":{"x.com.samsung.da.instantaneousPower":"-500","x.com.samsung.da.instantaneousPowerUnit":"W","x.com.samsung.da.cumulativePower":"63600","x.com.samsung.da.cumulativeUnit":"Wh"}},
    \\ {"href":"/power/vs/0","rep":{"x.com.samsung.da.power":"Off"}},
    \\ {"href":"/power/0","rep":{"value":false}},
    \\ {"href":"/remotectrl/vs/0","rep":{"x.com.samsung.da.remoteControlEnabled":"false"}},
    \\ {"href":"/washer/vs/0","rep":{"x.com.samsung.da.wrinklePrevent":"Off"}},
    \\ {"href":"/airdresseroption/sanitize/vs/0","rep":{"x.com.samsung.da.sanitize":"Off","x.com.samsung.da.supportedSanitize":["On","Off"]}},
    \\ {"href":"/wm/setinfo/vs/0","rep":{"x.com.samsung.da.isModelSettingWithoutSC":"false","x.com.samsung.da.isModelSettingPowerOnOff":"true"}},
    \\ {"href":"/alarms/vs/0","rep":{}}
    \\]}
;

/// A sanitized washer-like capture. It has no sanitize or wrinklePrevent
/// property, uses the WithoutSC model setting, and disables PowerOnOff.
pub const washer_capture_json =
    \\{"device0":[
    \\ {"rt":["x.com.samsung.devcol","oic.wk.col"],"if":["oic.if.baseline","oic.if.ll","oic.if.b"]},
    \\ {"href":"/information/vs/0","rep":{"x.com.samsung.da.modelNum":"SMT_WM_TP1_SYNTHETIC","x.com.samsung.da.description":"SMT_Washer","x.com.samsung.da.serialNum":"SYNTHETIC_SERIAL"}},
    \\ {"href":"/operational/state/vs/0","rep":{"x.com.samsung.da.state":"Ready","x.com.samsung.da.remainingTime":"02:43:00","x.com.samsung.da.progress":"None","x.com.samsung.da.supportedProgress":["None","Wash","Rinse","Spin","Finish"]}},
    \\ {"href":"/energy/consumption/vs/0","rep":{"x.com.samsung.da.instantaneousPower":"-500","x.com.samsung.da.instantaneousPowerUnit":"W","x.com.samsung.da.cumulativePower":"18800","x.com.samsung.da.cumulativeUnit":"Wh"}},
    \\ {"href":"/power/vs/0","rep":{"x.com.samsung.da.power":"On"}},
    \\ {"href":"/power/0","rep":{"value":true}},
    \\ {"href":"/remotectrl/vs/0","rep":{"x.com.samsung.da.remoteControlEnabled":"false"}},
    \\ {"href":"/washer/vs/0","rep":{"x.com.samsung.da.supportedWaterTemperature":["None","Cold","20","30","40"],"x.com.samsung.da.supportedSpinLevel":["NoSpin","400","800"]}},
    \\ {"href":"/wm/setinfo/vs/0","rep":{"x.com.samsung.da.isModelSettingWithoutSC":"true","x.com.samsung.da.isModelSettingPowerOnOff":"false"}},
    \\ {"href":"/course/vs/0","rep":{"x.com.samsung.da.supportedModes":["HOMECARE_WIZARD_V2"]}}
    \\]}
;

/// The washer wraps `/oic/d` in an indefinite map but uses definite arrays
/// and text. Only the container shape is from hardware; all data is synthetic.
pub const washer_identity_cbor: []const u8 = "\xbf" ++
    "\x62di\x75" ++ washer_di ++
    "\x61n\x70Synthetic washer" ++
    "\x62rt\x82\x6coic.r.device\x77x.com.samsung.da.device" ++
    "\x62if\x82\x6foic.if.baseline\x69oic.if.ll" ++
    "\x78\x19x.com.samsung.da.modelNum\x74SMT_WM_TP1_SYNTHETIC" ++
    "\x78\x1cx.com.samsung.da.description\x6aSMT_Washer" ++
    "\x78\x1ax.com.samsung.da.serialNum\x70SYNTHETIC_SERIAL" ++
    "\xff";

pub const malformed_cbor = [_]u8{ 0xa1, 0x62, 'd', 'i', 0x61 };
pub const duplicate_di_cbor = [_]u8{
    0xa2, 0x62, 'd', 'i',  0x61, 'a',
    0x62, 'd',  'i', 0x61, 'b',
};

fn jsonToCborValue(allocator: std.mem.Allocator, value: std.json.Value) h.DriverError!codec.Value {
    return switch (value) {
        .null => .{ .null_value = {} },
        .bool => |flag| .{ .boolean = flag },
        .integer => |integer| .{ .integer = integer },
        .float => error.InvalidConfig,
        .number_string => |text| blk: {
            const integer = std.fmt.parseInt(i64, text, 10) catch return error.InvalidConfig;
            break :blk .{ .integer = integer };
        },
        .string => |text| .{ .text = text },
        .array => |array| blk: {
            const items = try allocator.alloc(codec.Value, array.items.len);
            for (array.items, 0..) |item, index| {
                items[index] = try jsonToCborValue(allocator, item);
            }
            break :blk .{ .array = items };
        },
        .object => |object| blk: {
            const pairs = try allocator.alloc(codec.CborPair, object.count());
            var iterator = object.iterator();
            var index: usize = 0;
            while (iterator.next()) |entry| : (index += 1) {
                pairs[index] = .{
                    .key = .{ .text = entry.key_ptr.* },
                    .value = try jsonToCborValue(allocator, entry.value_ptr.*),
                };
            }
            break :blk .{ .map = pairs };
        },
    };
}

fn parseCapture(allocator: std.mem.Allocator, capture_json: []const u8) h.DriverError!std.json.Value {
    if (capture_json.len > 256 * 1024) return error.InvalidConfig;
    return std.json.parseFromSliceLeaky(std.json.Value, allocator, capture_json, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
        .parse_numbers = true,
        .allocate = .alloc_if_needed,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidConfig,
    };
}

/// Encode arbitrary JSON-shaped fixture data as strict CBOR. This is used only
/// by tests; production decoding is always bounded by codec.cborDecode.
pub fn jsonPayload(allocator: std.mem.Allocator, json_text: []const u8) h.DriverError![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const parsed = try parseCapture(arena_state.allocator(), json_text);
    const converted = try jsonToCborValue(arena_state.allocator(), parsed);
    return codec.cborEncode(allocator, converted);
}

/// Render a sanitized capture as the top-level CBOR array returned by many
/// SmartThings `/device/0` implementations.
pub fn collectionPayload(allocator: std.mem.Allocator, capture_json: []const u8) h.DriverError![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const parsed = try parseCapture(arena_state.allocator(), capture_json);
    const object = switch (parsed) {
        .object => |value| value,
        else => return error.InvalidConfig,
    };
    const device_value = object.get("device0") orelse return error.InvalidConfig;
    const entries = switch (device_value) {
        .array => |value| value,
        else => return error.InvalidConfig,
    };
    const values = try arena_state.allocator().alloc(codec.Value, entries.items.len);
    for (entries.items, 0..) |entry, index| {
        values[index] = try jsonToCborValue(arena_state.allocator(), entry);
    }
    return codec.cborEncode(allocator, .{ .array = values });
}

/// Render one captured resource's `rep` map as a leaf GET response. A missing
/// resource returns null so callers can script a 4.04 response.
pub fn leafPayload(
    allocator: std.mem.Allocator,
    capture_json: []const u8,
    path: []const u8,
) h.DriverError!?[]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const parsed = try parseCapture(arena_state.allocator(), capture_json);
    const object = switch (parsed) {
        .object => |value| value,
        else => return error.InvalidConfig,
    };
    const device_value = object.get("device0") orelse return error.InvalidConfig;
    const entries = switch (device_value) {
        .array => |value| value,
        else => return error.InvalidConfig,
    };
    for (entries.items) |entry| {
        const entry_object = switch (entry) {
            .object => |value| value,
            else => continue,
        };
        const href_value = entry_object.get("href") orelse continue;
        const href = switch (href_value) {
            .string => |value| value,
            else => continue,
        };
        if (!std.mem.eql(u8, href, path)) continue;
        const rep = entry_object.get("rep") orelse return error.InvalidConfig;
        const converted = try jsonToCborValue(arena_state.allocator(), rep);
        return try codec.cborEncode(allocator, converted);
    }
    return null;
}

pub fn oicdPayload(allocator: std.mem.Allocator, di: []const u8) h.DriverError![]u8 {
    const rt_values = [_]codec.Value{
        .{ .text = "oic.r.device" },
        .{ .text = "x.com.samsung.da.device" },
    };
    const pairs = [_]codec.CborPair{
        .{ .key = .{ .text = "di" }, .value = .{ .text = di } },
        .{ .key = .{ .text = "n" }, .value = .{ .text = "Synthetic SmartThings appliance" } },
        .{ .key = .{ .text = "rt" }, .value = .{ .array = &rt_values } },
    };
    return codec.cborEncode(allocator, .{ .map = &pairs });
}

// ---------------------------------------------------------------------------
// Fake DTLS transport with scripted CoAP replies

pub const Script = struct {
    method: ?codec.CoapMethod = null,
    code: ?u8 = null,
    payload: []const u8 = "",
    content_format: ?u16 = codec.content_format_cbor,
    send_error: ?h.DriverError = null,
    poll_error: ?h.DriverError = null,
    close_reason: ?h.DtlsCloseReason = null,
    separate: bool = false,
    non_confirmable: bool = false,
    block_size: ?usize = null,
    omit_final_block2: bool = false,
};

const ScriptEntry = struct {
    path: []u8,
    script: Script,
};

pub const OpenRecord = struct {
    endpoint: []u8,
    port: u16,
    certificate_chain_pem: []u8,
    private_key_pem: []u8,
    timeout_ms: u32,
    mtu: u16,
};

pub const RequestRecord = struct {
    method: ?codec.CoapMethod = null,
    msg_type: codec.CoapType = .confirmable,
    code: u8 = 0,
    mid: u16 = 0,
    token: [8]u8 = @splat(0),
    token_len: usize = 0,
    path: []const u8 = &.{},
    query: []const u8 = &.{},
    accept: ?u16 = null,
    content_format: ?u16 = null,
    block2: ?codec.Block2 = null,
    payload: []const u8 = &.{},
    timeout_ms: u32 = 0,
    is_empty_ack: bool = false,
};

const OwnedEvent = struct {
    seq: u64,
    payload: []const u8,
};

pub const FakeDtlsTransport = struct {
    allocator: std.mem.Allocator,
    scripts: std.ArrayList(ScriptEntry) = .empty,
    requests: std.ArrayList(RequestRecord) = .empty,
    events: std.ArrayList(OwnedEvent) = .empty,
    delivered: std.ArrayList(h.DtlsEvent) = .empty,
    last_open: ?OpenRecord = null,
    open_count: usize = 0,
    mint_count: usize = 0,
    close_count: usize = 0,
    next_session: u64 = 1,
    active_session: ?u64 = null,
    block2_first: ?usize = null,
    next_seq: u64 = 1,
    next_response_mid: u16 = 0x8000,
    next_poll_error: ?h.DriverError = null,
    next_close_reason: ?h.DtlsCloseReason = null,
    next_gap: bool = false,
    one_event_per_poll: bool = false,
    open_error: ?h.DriverError = null,
    mint_error: ?h.DriverError = null,
    close_error: ?h.DriverError = null,
    mint_certificate_pem: []const u8 = certificate_pem,
    mint_private_key_pem: []const u8 = private_key_pem,

    pub fn init(allocator: std.mem.Allocator) FakeDtlsTransport {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *FakeDtlsTransport) void {
        self.clearScripts();
        self.scripts.deinit(self.allocator);
        for (self.requests.items) |request| {
            if (request.path.len != 0) self.allocator.free(request.path);
            if (request.query.len != 0) self.allocator.free(request.query);
            if (request.payload.len != 0) self.allocator.free(request.payload);
        }
        self.requests.deinit(self.allocator);
        self.clearEvents();
        self.events.deinit(self.allocator);
        self.delivered.deinit(self.allocator);
        if (self.last_open) |open_record| {
            self.allocator.free(open_record.endpoint);
            self.allocator.free(open_record.certificate_chain_pem);
            self.allocator.free(open_record.private_key_pem);
        }
        self.last_open = null;
    }

    pub fn asTransport(self: *FakeDtlsTransport) h.DtlsTransport {
        return .{
            .ptr = self,
            .open_fn = open,
            .send_fn = send,
            .poll_fn = poll,
            .close_fn = close,
            .mint_certificate_fn = mintCertificate,
        };
    }

    pub fn putScript(self: *FakeDtlsTransport, path: []const u8, script: Script) !void {
        const path_copy = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(path_copy);
        const payload_copy = if (script.payload.len == 0)
            &.{}
        else
            try self.allocator.dupe(u8, script.payload);
        errdefer if (payload_copy.len != 0) self.allocator.free(payload_copy);
        var owned_script = script;
        owned_script.payload = payload_copy;
        try self.scripts.append(self.allocator, .{ .path = path_copy, .script = owned_script });
    }

    pub fn clearScripts(self: *FakeDtlsTransport) void {
        for (self.scripts.items) |entry| {
            self.allocator.free(entry.path);
            if (entry.script.payload.len != 0) self.allocator.free(entry.script.payload);
        }
        self.scripts.clearRetainingCapacity();
    }

    fn scriptFor(self: *const FakeDtlsTransport, path: []const u8, method: ?codec.CoapMethod) ?Script {
        var wildcard: ?Script = null;
        var index = self.scripts.items.len;
        while (index > 0) {
            index -= 1;
            const entry = self.scripts.items[index];
            if (!std.mem.eql(u8, entry.path, path)) continue;
            if (entry.script.method != null and entry.script.method.? == method) return entry.script;
            if (entry.script.method == null and wildcard == null) wildcard = entry.script;
        }
        return wildcard;
    }

    fn clearEvents(self: *FakeDtlsTransport) void {
        for (self.events.items) |event| self.allocator.free(event.payload);
        self.events.clearRetainingCapacity();
        self.delivered.clearRetainingCapacity();
        self.next_seq = 1;
    }

    fn enqueueRaw(self: *FakeDtlsTransport, payload: []const u8) !void {
        const copy = if (payload.len == 0)
            &.{}
        else
            try self.allocator.dupe(u8, payload);
        errdefer if (copy.len != 0) self.allocator.free(copy);
        try self.events.append(self.allocator, .{ .seq = self.next_seq, .payload = copy });
        self.next_seq += 1;
    }

    fn enqueueResponse(
        self: *FakeDtlsTransport,
        msg_type: codec.CoapType,
        code: u8,
        mid: u16,
        token: []const u8,
        content_format: ?u16,
        block2: ?codec.Block2,
        payload: []const u8,
    ) !void {
        const encoded = try codec.encodeResponse(
            self.allocator,
            msg_type,
            code,
            mid,
            token,
            content_format,
            block2,
            payload,
        );
        defer self.allocator.free(encoded);
        try self.enqueueRaw(encoded);
    }

    fn recordRequest(self: *FakeDtlsTransport, payload: []const u8, timeout_ms: u32) !usize {
        const message = try codec.parseMessage(payload);
        var path_buffer: [512]u8 = undefined;
        const path = if (message.code == codec.code_empty)
            ""
        else
            try codec.pathFromMessage(&message, &path_buffer);
        var query_buffer: [512]u8 = undefined;
        const query = if (message.code == codec.code_empty)
            ""
        else
            try codec.queryFromMessage(&message, &query_buffer);
        const accept = try codec.acceptOf(&message);
        const content_format = try codec.contentFormatOf(&message);
        const block2 = try codec.block2Of(&message);
        const method: ?codec.CoapMethod = switch (message.code) {
            codec.code_get => .get,
            codec.code_post => .post,
            else => null,
        };
        const path_copy = if (path.len == 0) &.{} else try self.allocator.dupe(u8, path);
        errdefer if (path_copy.len != 0) self.allocator.free(path_copy);
        const query_copy = if (query.len == 0) &.{} else try self.allocator.dupe(u8, query);
        errdefer if (query_copy.len != 0) self.allocator.free(query_copy);
        const payload_copy = if (message.payload.len == 0) &.{} else try self.allocator.dupe(u8, message.payload);
        errdefer if (payload_copy.len != 0) self.allocator.free(payload_copy);
        var record = RequestRecord{
            .method = method,
            .msg_type = message.msg_type,
            .code = message.code,
            .mid = message.mid,
            .token_len = message.token_len,
            .path = path_copy,
            .query = query_copy,
            .accept = accept,
            .content_format = content_format,
            .block2 = block2,
            .payload = payload_copy,
            .timeout_ms = timeout_ms,
            .is_empty_ack = message.msg_type == .acknowledgement and message.code == codec.code_empty,
        };
        @memcpy(&record.token, &message.token);
        try self.requests.append(self.allocator, record);
        return self.requests.items.len - 1;
    }

    fn open(ptr: *anyopaque, options: h.DtlsOpenOptions, session_id: *u64) h.DriverError!void {
        const self: *FakeDtlsTransport = @ptrCast(@alignCast(ptr));
        self.open_count += 1;
        if (self.open_error) |err| return err;
        if (self.last_open) |old| {
            self.allocator.free(old.endpoint);
            self.allocator.free(old.certificate_chain_pem);
            self.allocator.free(old.private_key_pem);
            self.last_open = null;
        }
        const endpoint_copy = try self.allocator.dupe(u8, options.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        const cert_copy = try self.allocator.dupe(u8, options.certificate_chain_pem);
        errdefer self.allocator.free(cert_copy);
        const key_copy = try self.allocator.dupe(u8, options.private_key_pem);
        errdefer self.allocator.free(key_copy);
        self.last_open = .{
            .endpoint = endpoint_copy,
            .port = options.port,
            .certificate_chain_pem = cert_copy,
            .private_key_pem = key_copy,
            .timeout_ms = options.timeout_ms,
            .mtu = options.mtu,
        };
        self.clearEvents();
        self.block2_first = null;
        self.next_poll_error = null;
        self.next_close_reason = null;
        self.active_session = self.next_session;
        session_id.* = self.next_session;
        self.next_session += 1;
    }

    fn send(ptr: *anyopaque, session_id: u64, payload: []const u8, timeout_ms: u32) h.DriverError!void {
        const self: *FakeDtlsTransport = @ptrCast(@alignCast(ptr));
        const record_index = try self.recordRequest(payload, timeout_ms);
        const record = self.requests.items[record_index];
        if (record.is_empty_ack) return;
        if (self.active_session == null or self.active_session.? != session_id) return error.Transport;
        const method = record.method orelse return error.InvalidResponse;
        const script = self.scriptFor(record.path, method) orelse return error.Transport;
        if (script.send_error) |err| return err;
        if (script.poll_error) |err| {
            self.next_poll_error = err;
            return;
        }
        if (script.close_reason) |reason| {
            self.next_close_reason = reason;
            return;
        }

        const code = script.code orelse if (method == .post) codec.code_changed else codec.code_content;
        var response_payload = script.payload;
        var response_block: ?codec.Block2 = null;
        if (script.block_size) |size| {
            if (size < 16 or size > 1024) return error.InvalidConfig;
            var szx: u3 = 0;
            var remaining = size;
            while (remaining > 16) : (remaining >>= 1) szx += 1;
            if (remaining != 16) return error.InvalidConfig;
            const requested_num: u32 = if (record.block2) |block| block.num else 0;
            // The appliance ignores follow-up GETs outside the original transfer.
            if (requested_num == 0) {
                self.block2_first = record_index;
            } else {
                const first = self.requests.items[self.block2_first orelse return];
                if (!std.mem.eql(u8, first.path, record.path) or
                    !std.mem.eql(u8, first.token[0..first.token_len], record.token[0..record.token_len])) return;
            }
            const start_u64 = @as(u64, requested_num) * @as(u64, size);
            const start: usize = if (start_u64 > script.payload.len) script.payload.len else @intCast(start_u64);
            const end = @min(start + size, script.payload.len);
            response_payload = script.payload[start..end];
            response_block = .{
                .num = requested_num,
                .more = end < script.payload.len,
                .szx = szx,
            };
            if (!response_block.?.more) {
                self.block2_first = null;
                if (script.omit_final_block2) response_block = null;
            }
        }
        const response_format = if (response_payload.len != 0 or response_block != null)
            script.content_format
        else
            null;
        const message = try codec.parseMessage(payload);
        if (script.separate) {
            const ack = codec.encodeEmptyAck(message.mid);
            try self.enqueueRaw(&ack);
            const mid = self.next_response_mid;
            self.next_response_mid +%= 1;
            try self.enqueueResponse(
                .confirmable,
                code,
                mid,
                message.tokenSlice(),
                response_format,
                response_block,
                response_payload,
            );
        } else if (script.non_confirmable) {
            const mid = self.next_response_mid;
            self.next_response_mid +%= 1;
            try self.enqueueResponse(
                .non_confirmable,
                code,
                mid,
                message.tokenSlice(),
                response_format,
                response_block,
                response_payload,
            );
        } else {
            try self.enqueueResponse(
                .acknowledgement,
                code,
                message.mid,
                message.tokenSlice(),
                response_format,
                response_block,
                response_payload,
            );
        }
    }

    fn poll(
        ptr: *anyopaque,
        session_id: u64,
        after_seq: u64,
        wait_ms: u32,
        max_events: u8,
        result: *h.DtlsPollResult,
    ) h.DriverError!void {
        const self: *FakeDtlsTransport = @ptrCast(@alignCast(ptr));
        _ = session_id;
        _ = wait_ms;
        if (self.next_poll_error) |err| {
            self.next_poll_error = null;
            return err;
        }
        self.delivered.clearRetainingCapacity();
        var count: usize = 0;
        for (self.events.items) |event| {
            if (event.seq <= after_seq) continue;
            if (count >= max_events) break;
            try self.delivered.append(self.allocator, .{ .seq = event.seq, .payload = event.payload });
            count += 1;
            if (self.one_event_per_poll) break;
        }
        result.* = .{
            .events = self.delivered.items,
            .latest_seq = if (self.next_seq == 0) 0 else self.next_seq - 1,
        };
        if (self.next_gap) {
            self.next_gap = false;
            result.gap_after_seq = after_seq;
            result.gap_dropped = 1;
        }
        if (self.next_close_reason) |reason| {
            self.next_close_reason = null;
            result.close_reason = reason;
        }
    }

    fn close(ptr: *anyopaque, session_id: u64, timeout_ms: u32) h.DriverError!void {
        const self: *FakeDtlsTransport = @ptrCast(@alignCast(ptr));
        _ = timeout_ms;
        self.close_count += 1;
        if (self.active_session) |active| {
            if (active == session_id) self.active_session = null;
        }
        if (self.close_error) |err| return err;
    }

    fn mintCertificate(ptr: *anyopaque, certificate: *h.DtlsCertificate) h.DriverError!void {
        const self: *FakeDtlsTransport = @ptrCast(@alignCast(ptr));
        self.mint_count += 1;
        if (self.mint_error) |err| return err;
        certificate.* = .{
            .certificate_pem = self.mint_certificate_pem,
            .private_key_pem = self.mint_private_key_pem,
        };
    }

    pub fn requestCount(self: *const FakeDtlsTransport) usize {
        return self.requests.items.len;
    }

    pub fn countMethodPath(self: *const FakeDtlsTransport, method: codec.CoapMethod, path: []const u8) usize {
        var count: usize = 0;
        for (self.requests.items) |request| {
            if (request.method == method and std.mem.eql(u8, request.path, path)) count += 1;
        }
        return count;
    }

    pub fn postCount(self: *const FakeDtlsTransport) usize {
        var count: usize = 0;
        for (self.requests.items) |request| {
            if (request.method == .post) count += 1;
        }
        return count;
    }

    pub fn lastRequest(self: *const FakeDtlsTransport) ?RequestRecord {
        if (self.requests.items.len == 0) return null;
        return self.requests.items[self.requests.items.len - 1];
    }
};

/// Populate a fake with a complete capture and successful default writes.
pub fn scriptCapture(
    fake: *FakeDtlsTransport,
    allocator: std.mem.Allocator,
    di: []const u8,
    capture_json: []const u8,
) !void {
    const identity = try oicdPayload(allocator, di);
    defer allocator.free(identity);
    try fake.putScript(codec.path_oic_d, .{ .payload = identity });

    const collection = try collectionPayload(allocator, capture_json);
    defer allocator.free(collection);
    try fake.putScript(codec.path_device, .{ .payload = collection });

    for (codec.leaf_paths) |path| {
        if (try leafPayload(allocator, capture_json, path)) |payload| {
            defer allocator.free(payload);
            try fake.putScript(path, .{ .payload = payload });
        } else {
            try fake.putScript(path, .{ .code = 132 });
        }
    }
    if (try leafPayload(allocator, capture_json, codec.path_power0)) |payload| {
        defer allocator.free(payload);
        try fake.putScript(codec.path_power0, .{ .method = .get, .payload = payload });
    }
    const write_paths = [_][]const u8{
        codec.path_operational,
        codec.path_power0,
        codec.path_power,
        codec.path_washer,
        codec.path_sanitize,
    };
    for (write_paths) |path| {
        try fake.putScript(path, .{ .method = .post, .code = codec.code_changed });
    }
}

// ---------------------------------------------------------------------------
// Small deterministic host/test doubles

pub const SecretEntry = struct {
    scope: []u8,
    key: []u8,
    value: []u8,
};

pub const FakeSecrets = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(SecretEntry) = .empty,
    get_calls: usize = 0,

    pub fn init(allocator: std.mem.Allocator) FakeSecrets {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *FakeSecrets) void {
        for (self.entries.items) |entry| {
            self.allocator.free(entry.scope);
            self.allocator.free(entry.key);
            self.allocator.free(entry.value);
        }
        self.entries.deinit(self.allocator);
    }

    pub fn put(self: *FakeSecrets, scope: []const u8, key: []const u8, value: []const u8) !void {
        const scope_copy = try self.allocator.dupe(u8, scope);
        errdefer self.allocator.free(scope_copy);
        const key_copy = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_copy);
        const value_copy = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(value_copy);
        try self.entries.append(self.allocator, .{
            .scope = scope_copy,
            .key = key_copy,
            .value = value_copy,
        });
    }

    pub fn asSecrets(self: *FakeSecrets) h.Secrets {
        return .{ .ptr = self, .get_fn = get };
    }

    fn get(ptr: *anyopaque, reference: h.SecretRef) h.DriverError![]const u8 {
        const self: *FakeSecrets = @ptrCast(@alignCast(ptr));
        self.get_calls += 1;
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.scope, reference.scope) and std.mem.eql(u8, entry.key, reference.key)) {
                return entry.value;
            }
        }
        return error.Unauthorized;
    }
};

pub const Harness = struct {
    allocator: std.mem.Allocator = undefined,
    scratch_buffer: [64 * 1024]u8 = undefined,
    scratch: h.Scratch = undefined,
    clock: h.Clock = .{ .mono_ms = 0, .utc_ms = 1_700_000_000_000 },
    cancellation: h.Cancellation = .{},
    logger: h.Logger = .{},
    secrets: FakeSecrets = undefined,
    dtls: FakeDtlsTransport = undefined,
    context: h.Context = undefined,

    pub fn init(self: *Harness, allocator: std.mem.Allocator) void {
        self.allocator = allocator;
        self.scratch = h.Scratch.init(&self.scratch_buffer);
        self.secrets = FakeSecrets.init(allocator);
        self.dtls = FakeDtlsTransport.init(allocator);
        self.context = .{
            .allocator = allocator,
            .scratch = &self.scratch,
            .clock = &self.clock,
            .cancellation = &self.cancellation,
            .logger = self.logger,
            .transport = .{},
            .dtls = self.dtls.asTransport(),
            .secrets = self.secrets.asSecrets(),
            .ble = .{},
        };
    }

    pub fn deinit(self: *Harness) void {
        self.dtls.deinit();
        self.secrets.deinit();
    }

    pub fn putSecret(self: *Harness, scope: []const u8, key: []const u8, value: []const u8) !void {
        try self.secrets.put(scope, key, value);
    }

    pub fn putDefaultSecret(self: *Harness) !void {
        try self.putSecret(codec.integration_id, codec.secret_key, combined_pem);
    }

    pub fn instanceConfig(self: *Harness, di: []const u8) h.InstanceConfig {
        _ = self;
        return .{
            .integration_id = codec.integration_id,
            .config_version = 1,
            .external_id = di,
            .endpoint = host,
            .port = port,
            .secret = .{ .scope = codec.integration_id, .key = codec.secret_key },
            .settings = codec.settings_json,
        };
    }

    pub fn advance(self: *Harness, mono_ms: u64, utc_ms: u64) void {
        self.clock.mono_ms += mono_ms;
        self.clock.utc_ms += utc_ms;
    }
};

pub const FakeSetupFlow = struct {
    flow: h.Flow = undefined,
    arena: std.heap.ArenaAllocator = undefined,
    next_counter: u64 = 1,
    current_token: ?h.StepToken = null,
    stale_rejections: usize = 0,

    pub fn init(
        self: *FakeSetupFlow,
        allocator: std.mem.Allocator,
        integration_id: []const u8,
        candidate: h.Candidate,
        dtls: h.DtlsTransport,
    ) void {
        self.arena = std.heap.ArenaAllocator.init(allocator);
        self.next_counter = 1;
        self.current_token = null;
        self.stale_rejections = 0;
        self.flow = .{
            .ptr = self,
            .integration_id = integration_id,
            .candidate = candidate,
            .token_fn = nextToken,
            .allocator = self.arena.allocator(),
            .dtls = dtls,
        };
    }

    pub fn deinit(self: *FakeSetupFlow) void {
        self.arena.deinit();
    }

    fn nextToken(ptr: *anyopaque) h.StepToken {
        const self: *FakeSetupFlow = @ptrCast(@alignCast(ptr));
        self.next_counter += 1;
        var token: h.StepToken = @splat(0);
        var counter = self.next_counter;
        var index: usize = 16;
        while (index > 0 and counter > 0) {
            index -= 1;
            token[index] = @truncate(counter);
            counter >>= 8;
        }
        self.current_token = token;
        return token;
    }

    fn checkToken(self: *FakeSetupFlow, token: h.StepToken) h.DriverError!void {
        const current = self.current_token orelse {
            self.stale_rejections += 1;
            return error.InvalidConfig;
        };
        if (!std.mem.eql(u8, &token, &current)) {
            self.stale_rejections += 1;
            return error.InvalidConfig;
        }
    }

    fn validateInput(self: *FakeSetupFlow, input: h.Input) h.DriverError!void {
        switch (input) {
            .start, .cancel => {},
            .confirmation => |confirmation| try self.checkToken(confirmation.token),
            .fields => |fields| try self.checkToken(fields.token),
            .retry => |retry| try self.checkToken(retry.token),
        }
    }

    fn stepToken(step: h.Step) h.StepToken {
        return switch (step) {
            .information => |value| value.token,
            .physical_button => |value| value.token,
            .form => |value| value.token,
            .selection => |value| value.token,
            .completion => |value| value.token,
            .failure => |value| value.token,
        };
    }

    pub fn dispatchSetup(self: *FakeSetupFlow, comptime driver_module: type, input: h.Input) h.DriverError!h.Step {
        try self.validateInput(input);
        self.current_token = null;
        errdefer self.current_token = null;
        const step = try driver_module.Driver.setup(&self.flow, input);
        const token = stepToken(step);
        const current = self.current_token orelse return error.InvalidConfig;
        if (!std.mem.eql(u8, &token, &current)) return error.InvalidConfig;
        return step;
    }
};

pub const Observation = struct {
    external_device: []u8,
    endpoint: []u8,
    kind: h.Kind,
    value: h.Value,
    quality: h.Quality,
    observed_utc_ms: u64,
};

pub const RecordingSink = struct {
    allocator: std.mem.Allocator,
    observations: std.ArrayList(Observation) = .empty,

    pub fn init(allocator: std.mem.Allocator) RecordingSink {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RecordingSink) void {
        for (self.observations.items) |observation| {
            self.allocator.free(observation.external_device);
            self.allocator.free(observation.endpoint);
            if (observation.value == .symbol) self.allocator.free(observation.value.symbol);
        }
        self.observations.deinit(self.allocator);
    }

    pub fn asSink(self: *RecordingSink) h.Sink {
        return .{ .ptr = self, .observe_fn = observe, .event_fn = event };
    }

    fn observe(ptr: *anyopaque, key: h.Key, value: h.Value, quality: h.Quality, observed_utc_ms: u64) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        const external_copy = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(external_copy);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        var symbol_copy: ?[]u8 = null;
        if (value == .symbol) {
            symbol_copy = try self.allocator.dupe(u8, value.symbol);
        }
        errdefer if (symbol_copy) |copy| self.allocator.free(copy);
        const owned_value: h.Value = if (symbol_copy) |copy| .{ .symbol = copy } else value;
        try self.observations.append(self.allocator, .{
            .external_device = external_copy,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .value = owned_value,
            .quality = quality,
            .observed_utc_ms = observed_utc_ms,
        });
    }

    fn event(ptr: *anyopaque, key: h.Key, value: h.Value, vendor_event_id: []const u8) h.DriverError!void {
        _ = ptr;
        _ = key;
        _ = value;
        _ = vendor_event_id;
        return error.Unsupported;
    }

    pub fn find(self: *const RecordingSink, kind: h.Kind) ?Observation {
        for (self.observations.items) |observation| {
            if (observation.kind == kind) return observation;
        }
        return null;
    }
};

pub const InventoryDevice = struct {
    external_id: []u8,
    name: []u8,
};

pub const InventoryCapability = struct {
    external_device: []u8,
    endpoint: []u8,
    kind: h.Kind,
    descriptor: h.Descriptor,
};

pub const RecordingInventory = struct {
    allocator: std.mem.Allocator,
    devices: std.ArrayList(InventoryDevice) = .empty,
    capabilities: std.ArrayList(InventoryCapability) = .empty,

    pub fn init(allocator: std.mem.Allocator) RecordingInventory {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RecordingInventory) void {
        for (self.devices.items) |device_record| {
            self.allocator.free(device_record.external_id);
            self.allocator.free(device_record.name);
        }
        self.devices.deinit(self.allocator);
        for (self.capabilities.items) |capability_record| {
            self.allocator.free(capability_record.external_device);
            self.allocator.free(capability_record.endpoint);
        }
        self.capabilities.deinit(self.allocator);
    }

    pub fn asInventory(self: *RecordingInventory) h.Inventory {
        return .{ .ptr = self, .device_fn = device, .capability_fn = capability };
    }

    fn device(ptr: *anyopaque, external_id: []const u8, name: []const u8) h.DriverError!void {
        const self: *RecordingInventory = @ptrCast(@alignCast(ptr));
        const id_copy = try self.allocator.dupe(u8, external_id);
        errdefer self.allocator.free(id_copy);
        const name_copy = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_copy);
        try self.devices.append(self.allocator, .{ .external_id = id_copy, .name = name_copy });
    }

    fn capability(ptr: *anyopaque, key: h.Key, descriptor: h.Descriptor) h.DriverError!void {
        const self: *RecordingInventory = @ptrCast(@alignCast(ptr));
        const device_copy = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(device_copy);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        try self.capabilities.append(self.allocator, .{
            .external_device = device_copy,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .descriptor = descriptor,
        });
    }

    pub fn hasCapability(self: *const RecordingInventory, kind: h.Kind) bool {
        for (self.capabilities.items) |capability_record| {
            if (capability_record.kind == kind) return true;
        }
        return false;
    }
};

pub fn manualCandidate() h.Candidate {
    return .{ .advertisement = .{ .transport = .manual } };
}

pub fn writeCommand(di: []const u8, kind: h.Kind, value: h.Value, deadline_mono_ms: u64) h.Write {
    return .{
        .command_id = @splat(0),
        .key = .{
            .external_device = di,
            .endpoint = codec.capability_endpoint,
            .kind = kind,
        },
        .value = value,
        .deadline_mono_ms = deadline_mono_ms,
    };
}
