const std = @import("std");
const testing = std.testing;
const types = @import("types");
const wire = @import("wire");

fn expectDecodeError(expected: anyerror, bytes: []const u8) !void {
    const allocator = testing.allocator;
    if (wire.decodeMessage(allocator, bytes)) |value| {
        var msg = value;
        msg.deinit(allocator);
        return error.ExpectedDecodeError;
    } else |err| {
        try testing.expect(err == expected);
    }
}

fn decodeAndFree(bytes: []const u8) void {
    const allocator = testing.allocator;
    if (wire.decodeMessage(allocator, bytes)) |value| {
        var msg = value;
        msg.deinit(allocator);
    } else |_| {}
}

fn roundTripOracle(oracle: []const u8, compress: bool) !wire.Message {
    const allocator = testing.allocator;
    var msg = try wire.decodeMessage(allocator, oracle);
    errdefer msg.deinit(allocator);
    const encoded = try wire.encodeMessageAllocOptions(allocator, &msg, wire.max_message_len, .{ .compress = compress });
    defer allocator.free(encoded);
    try testing.expectEqualSlices(u8, oracle, encoded);
    return msg;
}

fn writeU16At(buf: []u8, offset: usize, value: u16) void {
    buf[offset] = @intCast((value >> 8) & 0xFF);
    buf[offset + 1] = @intCast(value & 0xFF);
}

fn writeU32At(buf: []u8, offset: usize, value: u32) void {
    buf[offset] = @intCast((value >> 24) & 0xFF);
    buf[offset + 1] = @intCast((value >> 16) & 0xFF);
    buf[offset + 2] = @intCast((value >> 8) & 0xFF);
    buf[offset + 3] = @intCast(value & 0xFF);
}

fn makeHeader(buf: []u8, id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) void {
    @memset(buf[0..wire.header_len], 0);
    writeU16At(buf, 0, id);
    writeU16At(buf, 2, flags);
    writeU16At(buf, 4, qd);
    writeU16At(buf, 6, an);
    writeU16At(buf, 8, ns);
    writeU16At(buf, 10, ar);
}

/// Independent test-vector constructor (not the production encoder).
fn makeOneAnswerMessage(buf: []u8, rtype: u16, rdata: []const u8, declared_rdlen: ?u16) usize {
    @memset(buf, 0);
    makeHeader(buf, 1, 0x8000, 1, 1, 0, 0);
    var pos: usize = wire.header_len;
    buf[pos] = 0; // root question
    pos += 1;
    writeU16At(buf, pos, wire.type_a);
    pos += 2;
    writeU16At(buf, pos, wire.class_in);
    pos += 2;
    buf[pos] = 0; // root answer owner
    pos += 1;
    writeU16At(buf, pos, rtype);
    pos += 2;
    writeU16At(buf, pos, wire.class_in);
    pos += 2;
    writeU32At(buf, pos, 60);
    pos += 4;
    writeU16At(buf, pos, declared_rdlen orelse @intCast(rdata.len));
    pos += 2;
    @memcpy(buf[pos .. pos + rdata.len], rdata);
    pos += rdata.len;
    return pos;
}

fn makePointerChainMessage(buf: []u8, chain_count: usize) usize {
    @memset(buf, 0);
    makeHeader(buf, 1, 0x8000, 0, 2, 0, 0);
    var pos: usize = wire.header_len;
    buf[pos] = 0; // first owner root, also the chain terminator at offset 12
    pos += 1;
    writeU16At(buf, pos, 65000);
    pos += 2;
    writeU16At(buf, pos, wire.class_in);
    pos += 2;
    writeU32At(buf, pos, 0);
    pos += 4;
    const rdata_len = chain_count * 2;
    writeU16At(buf, pos, @intCast(rdata_len));
    pos += 2;
    const rdata_start = pos;

    var i: usize = 0;
    while (i < chain_count) : (i += 1) {
        const target: usize = if (i == 0) wire.header_len else rdata_start + 2 * (i - 1);
        buf[rdata_start + 2 * i] = 0xC0 | @as(u8, @intCast((target >> 8) & 0x3F));
        buf[rdata_start + 2 * i + 1] = @intCast(target & 0xFF);
    }
    pos += rdata_len;

    // The second owner enters the last pointer; including this pointer the
    // traversal performs chain_count + 1 jumps before reaching root.
    const last_pointer = rdata_start + 2 * (chain_count - 1);
    buf[pos] = 0xC0 | @as(u8, @intCast((last_pointer >> 8) & 0x3F));
    buf[pos + 1] = @intCast(last_pointer & 0xFF);
    pos += 2;
    writeU16At(buf, pos, 65000);
    pos += 2;
    writeU16At(buf, pos, wire.class_in);
    pos += 2;
    writeU32At(buf, pos, 0);
    pos += 4;
    writeU16At(buf, pos, 0);
    pos += 2;
    return pos;
}

fn expectNeedMore(result: wire.TcpFeedResult) !void {
    switch (result) {
        .need_more => {},
        .frame => return error.UnexpectedFrame,
    }
}

fn expectFrame(result: wire.TcpFeedResult, expected: []const u8) !void {
    switch (result) {
        .need_more => return error.ExpectedFrame,
        .frame => |bytes| try testing.expectEqualSlices(u8, expected, bytes),
    }
}

// ---------------------------------------------------------------------------
// W01: valid wire, round trips, boundaries and EDNS
// ---------------------------------------------------------------------------

test "W01 mixed-case query preserves id class flags and echoed question case" {
    const oracle = [_]u8{
        0xBE, 0xEF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 'W',  'W',  'W',  0x07, 'E',  'x',  'a',  'm',  'p',  'l',  'e',
        0x03, 'C',  'O',  'M',  0x00, 0x00, 0x01, 0x00, 0x01,
    };

    const allocator = testing.allocator;
    var msg = try wire.decodeQuery(allocator, &oracle);
    defer msg.deinit(allocator);
    try testing.expectEqual(@as(u16, 0xBEEF), msg.header.id);
    try testing.expect(msg.header.rd());
    try testing.expect(!msg.header.qr());
    const question = &msg.question.?;
    try testing.expectEqualStrings("www.example.com.", question.name.asSlice());
    try testing.expectEqualStrings("WWW.Example.COM.", question.original_name.asSlice());
    try testing.expectEqual(wire.type_a, question.qtype);
    try testing.expectEqual(wire.class_in, question.qclass);

    const encoded = try wire.encodeMessageAlloc(allocator, &msg, wire.max_message_len);
    defer allocator.free(encoded);
    try testing.expectEqualSlices(u8, &oracle, encoded);
}

test "W01 A AAAA CNAME PTR TXT SRV HTTPS and unknown records round-trip to independent oracle" {
    const oracle = [_]u8{
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',
        0x00, 0x00, 0x01, 0x00, 0x01,

        // A
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',
        'e',  0x03, 'c',  'o',  'm',  0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x3C, 0x00, 0x04, 0xC0, 0x00, 0x02, 0x01,

        // AAAA 2001:db8::1
        0x07, 'e',  'x',  'a',
        'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',  0x00, 0x00, 0x1C, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10, 0x20, 0x01, 0x0D, 0xB8, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,

        // CNAME alias.example.net.
        0x07,
        'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',  0x00,
        0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x13, 0x05, 'a',
        'l',  'i',  'a',  's',  0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
        0x03, 'n',  'e',  't',  0x00,

        // PTR www.example.com.
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',
        'e',  0x03, 'c',  'o',  'm',  0x00, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x3C, 0x00, 0x11, 0x03, 'w',  'w',  'w',  0x07, 'e',  'x',  'a',
        'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',  0x00,

        // TXT "hello" "foo"
        0x07, 'e',  'x',
        'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',  0x00, 0x00, 0x10,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x0A, 0x05, 'h',  'e',  'l',
        'l',  'o',  0x03, 'f',  'o',  'o',

        // SRV 10 20 443 srv.example.net.
         0x07, 'e',  'x',  'a',  'm',  'p',
        'l',  'e',  0x03, 'c',  'o',  'm',  0x00, 0x00, 0x21, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x3C, 0x00, 0x17, 0x00, 0x0A, 0x00, 0x14, 0x01, 0xBB, 0x03,
        's',  'r',  'v',  0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03,
        'n',  'e',  't',  0x00,

        // HTTPS 1 svc.example.net. alpn=h2
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
        0x03, 'c',  'o',  'm',  0x00, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x3C, 0x00, 0x19, 0x00, 0x01, 0x03, 's',  'v',  'c',  0x07, 'e',  'x',
        'a',  'm',  'p',  'l',  'e',  0x03, 'n',  'e',  't',  0x00, 0x00, 0x01,
        0x00, 0x02, 'h',  '2',

        // Unknown type 65000, opaque DE AD BE EF
         0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
        0x03, 'c',  'o',  'm',  0x00, 0xFD, 0xE8, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x3C, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF,
    };

    var msg = try roundTripOracle(&oracle, false);
    defer msg.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 0x1234), msg.header.id);
    try testing.expectEqual(@as(usize, 8), msg.answers.len);

    try testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2, 1 }, msg.answers[0].data.a[0..]);
    try testing.expectEqual(@as(u8, 0x20), msg.answers[1].data.aaaa[0]);
    try testing.expectEqual(@as(u8, 0x01), msg.answers[1].data.aaaa[15]);
    try testing.expectEqualStrings("alias.example.net.", msg.answers[2].data.cname.asSlice());
    try testing.expectEqualStrings("www.example.com.", msg.answers[3].data.ptr.asSlice());
    try testing.expectEqualSlices(u8, &[_]u8{ 5, 'h', 'e', 'l', 'l', 'o', 3, 'f', 'o', 'o' }, msg.answers[4].data.txt);

    const srv = msg.answers[5].data.srv;
    try testing.expectEqual(@as(u16, 10), srv.priority);
    try testing.expectEqual(@as(u16, 20), srv.weight);
    try testing.expectEqual(@as(u16, 443), srv.port);
    try testing.expectEqualStrings("srv.example.net.", srv.target.asSlice());

    const https = msg.answers[6].data.https;
    try testing.expectEqual(@as(u16, 1), https.priority);
    try testing.expectEqualStrings("svc.example.net.", https.target.asSlice());
    try testing.expectEqualSlices(u8, &[_]u8{ 0, 1, 0, 2, 'h', '2' }, https.params);

    try testing.expectEqual(@as(u16, 65000), msg.answers[7].rtype);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF }, msg.answers[7].data.unknown);
}

test "W01 root question and non-IN class round-trip" {
    const oracle = [_]u8{
        0x00, 0x07, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x0C, 0x00, 0x03,
    };
    var msg = try roundTripOracle(&oracle, false);
    defer msg.deinit(testing.allocator);
    const question = &msg.question.?;
    try testing.expect(question.name.isRoot());
    try testing.expectEqualStrings(".", question.original_name.asSlice());
    try testing.expectEqual(wire.type_ptr, question.qtype);
    try testing.expectEqual(wire.class_ch, question.qclass);
    try testing.expectEqual(@as(usize, 1), try question.name.wireLen());
}

test "W01 every header flag opcode and rcode bit survives" {
    const oracle = [_]u8{
        0x42, 0x42, 0x9F, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    var msg = try roundTripOracle(&oracle, false);
    defer msg.deinit(testing.allocator);
    try testing.expect(msg.header.qr());
    try testing.expect(msg.header.aa());
    try testing.expect(msg.header.tc());
    try testing.expect(msg.header.rd());
    try testing.expect(msg.header.ra());
    try testing.expect(msg.header.z());
    try testing.expect(msg.header.ad());
    try testing.expect(msg.header.cd());
    try testing.expectEqual(@as(u4, 3), msg.header.opcode());
    try testing.expectEqual(@as(u4, 15), msg.header.rcode());
    try testing.expectEqual(@as(u16, 0x9FFF), msg.header.flags);
}

test "W01 EDNS payload limits flags version ext-rcode and options round-trip" {
    const oracle = [_]u8{
        0x01, 0x02, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x29, 0x04, 0xD0, 0x12, 0x34,
        0x80, 0x01, 0x00, 0x10, 0x00, 0x0A, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0xFD, 0xE9, 0x00, 0x00,
    };
    var msg = try roundTripOracle(&oracle, false);
    defer msg.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), msg.additionals.len);
    const edns = msg.edns.?;
    try testing.expectEqual(@as(u16, 1232), edns.udp_payload_size);
    try testing.expectEqual(@as(u8, 0x12), edns.ext_rcode);
    try testing.expectEqual(@as(u8, 0x34), edns.version);
    try testing.expectEqual(@as(u16, 0x8001), edns.flags);
    try testing.expect(edns.doBit());
    try testing.expectEqual(@as(usize, 16), edns.options.len);
    try testing.expectEqualSlices(u8, oracle[oracle.len - 16 ..], edns.options);
    try testing.expect(edns.optionsValid());
    try testing.expectEqual(@as(u16, 1232), wire.udpPayloadBudget(edns));
    try testing.expectEqual(@as(u16, 512), wire.udpPayloadBudget(null));
    try testing.expectEqual(@as(u16, 512), wire.udpPayloadBudget(wire.Edns{ .udp_payload_size = 128 }));
}

test "W01 compressed CNAME emits independently specified pointers" {
    const oracle = [_]u8{
        0x11, 0x11, 0x80, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',
        0x00, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x3C, 0x00, 0x06, 0x03, 'w',  'w',  'w',  0xC0, 0x0C,
    };
    var msg = try roundTripOracle(&oracle, true);
    defer msg.deinit(testing.allocator);
    try testing.expectEqualStrings("example.com.", msg.answers[0].name.asSlice());
    try testing.expectEqualStrings("www.example.com.", msg.answers[0].data.cname.asSlice());
}

// Keep serial and timers distinct, including a high-bit serial which is not a TTL.
const soa_timers = "\x80\x00\x00\x01\x00\x00\x0e\x10\x00\x00\x02\x58\x00\x01\x51\x80\x00\x00\x00\x3c";

test "W01 relocates NS MX and both SOA names across sections without rewriting opaque data" {
    // Independent wire layouts: repeated owners and the first NS target are
    // initially literal. Compressing them moves ns.x. from 32 to 31 and
    // a.b.ns.x. from 83 to 78. Every subsequent name must use the new offsets.
    const header = "\x12\x34\x81\x80\x00\x01\x00\x03\x00\x01\x00\x02" ++
        "\x01x\x00\x00\x0f\x00\x01";
    const original = header ++
        "\x01x\x00\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x06\x02ns\x01x\x00" ++
        "\x01x\x00\x00\x02\x00\x01\x00\x00\x00\x3d\x00\x02\xc0\x20" ++
        "\x01x\x00\x00\x0f\x00\x01\x00\x00\x00\x3e\x00\x04\x12\x34\xc0\x20" ++
        "\x01x\x00\x00\x06\x00\x01\x00\x00\x00\x78\x00\x1e\x01a\x01b\xc0\x20\x01r\xc0\x53" ++ soa_timers ++
        "\x01x\x00\xff\x00\x00\x01\x00\x00\x00\x01\x00\x02\xc0\x0c" ++
        "\x01x\x00\x00\x0f\x00\x01\x00\x00\x00\x02\x00\x04\x00\x02\xc0\x20";
    const expected = header ++
        "\xc0\x0c\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x05\x02ns\xc0\x0c" ++
        "\xc0\x0c\x00\x02\x00\x01\x00\x00\x00\x3d\x00\x02\xc0\x1f" ++
        "\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3e\x00\x04\x12\x34\xc0\x1f" ++
        "\xc0\x0c\x00\x06\x00\x01\x00\x00\x00\x78\x00\x1e\x01a\x01b\xc0\x1f\x01r\xc0\x4e" ++ soa_timers ++
        "\xc0\x0c\xff\x00\x00\x01\x00\x00\x00\x01\x00\x02\xc0\x0c" ++
        "\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x02\x00\x04\x00\x02\xc0\x1f";

    var msg = try wire.decodeMessage(testing.allocator, original);
    defer msg.deinit(testing.allocator);
    try testing.expectEqualStrings("ns.x.", msg.answers[1].data.ns.asSlice());
    try testing.expectEqual(@as(u16, 0x1234), msg.answers[2].data.mx.preference);
    try testing.expectEqualStrings("ns.x.", msg.answers[2].data.mx.exchange.asSlice());
    const soa = try msg.authorities[0].soa();
    try testing.expectEqualStrings("a.b.ns.x.", soa.mname.asSlice());
    try testing.expectEqualStrings("r.a.b.ns.x.", soa.rname.asSlice());
    try testing.expectEqual(@as(u32, 0x80000001), soa.serial);
    try testing.expectEqual(@as(u32, 3600), soa.refresh);
    try testing.expectEqual(@as(u32, 600), soa.retry);
    try testing.expectEqual(@as(u32, 86400), soa.expire);
    try testing.expectEqual(@as(u32, 60), soa.minimum);
    try testing.expectEqualSlices(u8, "\xc0\x0c", msg.additionals[0].data.unknown);
    try testing.expect(!msg.needsOriginalWire());

    var out: [512]u8 = undefined;
    const len = try wire.encodeMessageInto(&msg, &out);
    try testing.expectEqualSlices(u8, expected, out[0..len]);
    var frame: [514]u8 = undefined;
    const framed = try wire.writeTcpFrame(out[0..len], &frame);
    try testing.expectEqualSlices(u8, "\x00\x8a" ++ expected, frame[0..framed]);

    // A parseable mutation of the shared target must change the oracle.
    var changed = original.*;
    changed[33] = 'm';
    var other = try wire.decodeMessage(testing.allocator, &changed);
    defer other.deinit(testing.allocator);
    const mutated_len = try wire.encodeMessageInto(&other, &out);
    try testing.expect(!std.mem.eql(u8, expected, out[0..mutated_len]));
    try testing.expectEqualStrings("r.a.b.ms.x.", (try other.authorities[0].soa()).rname.asSlice());
    try expectDecodeError(error.TrailingBytes, original ++ "\x00");
}

test "W01 SOA accepts a compressed RNAME after a literal multi-label MNAME and checks terminal zone" {
    var buf: [128]u8 = undefined;
    const len = makeOneAnswerMessage(&buf, wire.type_soa, "\x02ns\x01z\x00\x04host\xc0\x1f" ++ soa_timers, null);
    var msg = try wire.decodeMessage(testing.allocator, buf[0..len]);
    defer msg.deinit(testing.allocator);
    var rr = msg.answers[0];
    const soa = try rr.soa();
    try testing.expectEqualStrings("ns.z.", soa.mname.asSlice());
    try testing.expectEqualStrings("host.z.", soa.rname.asSlice());
    const child = try wire.Name.parse("a.zone.test.");
    const neighbor = try wire.Name.parse("evilzone.test.");
    try testing.expect(rr.isSoaFor(&child, wire.class_in)); // root
    rr.name = try wire.Name.parse("zone.test.");
    try testing.expect(rr.isSoaFor(&child, wire.class_in));
    try testing.expect(rr.isSoaFor(&rr.name, wire.class_in));
    try testing.expect(!rr.isSoaFor(&neighbor, wire.class_in));
    try testing.expect(!rr.isSoaFor(&child, wire.class_ch));

    // The encoder must not copy a pointer even when compression is disabled.
    const expanded = try wire.encodeMessageIntoOptions(&msg, &buf, .{ .compress = false });
    try testing.expectEqualSlices(u8, "\x00\x22\x02ns\x01z\x00\x04host\x01z\x00" ++ soa_timers, buf[26..expanded]);
}

test "W01 legacy opaque name records need their original packet, not pointer-like binary fields" {
    var buf: [128]u8 = undefined;
    const signed = "\x00\x01\x08\x01\x00\x00\x00\x3c\x00\x00\x00\x04\x00\x00\x00\x02\x00\x01";
    for ([_]struct { rtype: u16, raw: []const u8, original: bool = true }{
        .{ .rtype = 17, .raw = "\x00\xc0\x0c" }, // RP
        .{ .rtype = 18, .raw = "\x00\x01\xc0\x0c" }, // AFSDB
        .{ .rtype = 21, .raw = "\x00\x01\xc0\x0c" }, // RT
        .{ .rtype = 23, .raw = "\xc0\x0c" }, // NSAP-PTR
        .{ .rtype = 24, .raw = signed ++ "\xc0\x0c\xff" }, // SIG
        .{ .rtype = 26, .raw = "\x00\x01\x00\xc0\x0c" }, // PX
        .{ .rtype = 30, .raw = "\xc0\x0c\x40" }, // NXT
        .{ .rtype = 35, .raw = "\x00\x01\x00\x02\x00\x00\x00\xc0\x0c" }, // NAPTR
        .{ .rtype = 36, .raw = "\xc0\x0c\x01x\x00", .original = false }, // KX preference
        .{ .rtype = 46, .raw = signed ++ "\x00\xc0\x0c", .original = false }, // RRSIG signature
        .{ .rtype = 0xff00, .raw = "\xc0\x0c", .original = false },
    }) |case| {
        const len = makeOneAnswerMessage(&buf, case.rtype, case.raw, null);
        var msg = try wire.decodeMessage(testing.allocator, buf[0..len]);
        defer msg.deinit(testing.allocator);
        try testing.expectEqual(case.original, msg.needsOriginalWire());
    }
}

test "W01 legacy mail names expand while DNAME and DNSSEC stay literal" {
    var buf: [128]u8 = undefined;
    var out: [128]u8 = undefined;
    for ([_]u16{ 3, 4, 7, 8, 9, 14 }) |rtype| {
        const pair = rtype == 14;
        const len = makeOneAnswerMessage(&buf, rtype, if (pair) "\xc0\x0c\xc0\x0c" else "\xc0\x0c", null);
        var msg = try wire.decodeMessage(testing.allocator, buf[0..len]);
        defer msg.deinit(testing.allocator);
        const written = try wire.encodeMessageIntoOptions(&msg, &out, .{ .compress = false });
        const expected = makeOneAnswerMessage(&buf, rtype, if (pair) "\x00\x00" else "\x00", null);
        try testing.expectEqualSlices(u8, buf[0..expected], out[0..written]);
    }

    const signed = "\x00\x01\x08\x01\x00\x00\x00\x3c\x00\x00\x00\x04\x00\x00\x00\x02\x00\x01";
    for ([_]struct { rtype: u16, raw: []const u8 }{
        .{ .rtype = 39, .raw = "\x01x\x00" },
        .{ .rtype = 46, .raw = signed ++ "\x01x\x00\xc0\x0c" },
        .{ .rtype = 47, .raw = "\x01x\x00\x00\x01\x40" },
    }) |case| {
        const len = makeOneAnswerMessage(&buf, case.rtype, case.raw, null);
        var msg = try roundTripOracle(buf[0..len], true);
        defer msg.deinit(testing.allocator);
    }
}

test "W01 EDNS version negotiation produces local BADVERS with the original question and no options" {
    const question = "\x01X\x00\x00\x01\x00\x01";
    var request = ("\x12\x34\x01\x30\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++
        "\x00\x00\x29\x04\xd0\x00\x00\x80\x01\x00\x0c\x00\x0a\x00\x08abcdefgh").*;
    const expected = "\x12\x34\x81\x90\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++
        "\x00\x00\x29\x04\xd0\x01\x00\x80\x00\x00\x00";
    for ([_]u8{ 0, 1, 255 }) |version| {
        request[25] = version;
        var query = try wire.decodeQuery(testing.allocator, &request);
        defer query.deinit(testing.allocator);
        try testing.expectEqual(version == 0, query.supportsEdnsVersion());
        if (version == 0) {
            try testing.expect(query.badversResponse(1232) == null);
            continue;
        }
        const response = query.badversResponse(1232).?;
        try testing.expectEqual(wire.FullRcode.badvers, response.fullRcode());
        const udp = try wire.encodeUdpResponse(testing.allocator, &response, 512);
        defer testing.allocator.free(udp.bytes);
        try testing.expectEqualSlices(u8, expected, udp.bytes);
        query.header.setQr(true);
        try testing.expect(query.badversResponse(1232) == null);
    }
}

test "W01 full RCODE survives OPT stripping and truncation without classifying extended errors as answers" {
    const negative = "\x00\x00\x06\x00\x01\x00\x00\x00\x78\x00\x16\x00\x00" ++ soa_timers;
    var bytes = ("\x00\x11\x81\x80\x00\x01\x00\x00\x00\x01\x00\x01" ++
        "\x01x\x00\x00\x01\x00\x01" ++ negative ++ "\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00").*;
    for ([_]u12{ 0, 3, 16, 19, 23, 4095 }) |code| {
        bytes[3] = 0x80 | @as(u8, @intCast(code & 15));
        bytes[bytes.len - 6] = @intCast(code >> 4);
        var msg = try wire.decodeMessage(testing.allocator, &bytes);
        defer msg.deinit(testing.allocator);
        const status = msg.fullRcode();
        try testing.expectEqual(code, status.toU12());
        try testing.expectEqual(code == 0 or code == 3, status.isAnswerStatus());
        try testing.expectEqual(if (code < 16) status else .servfail, status.forClient(false));
        try testing.expectEqual(if (code == 23) wire.FullRcode.servfail else status, status.forClient(true));

        const tc = try wire.encodeUdpResponse(testing.allocator, &msg, 30);
        defer testing.allocator.free(tc.bytes);
        try testing.expect(tc.truncated);
        try testing.expectEqual(bytes[3], tc.bytes[3]);
        try testing.expectEqual(bytes[bytes.len - 6], tc.bytes[24]);
        try msg.setFullRcode(.nxdomain);
        try testing.expectEqual(@as(u8, 0), msg.edns.?.ext_rcode);
        try msg.setFullRcode(status);
        try testing.expectEqual(code, msg.fullRcode().toU12());
        msg.edns = null;
        if (code > 15) try testing.expectError(error.InvalidEdns, msg.setFullRcode(status));
        try msg.setFullRcode(status.forClient(false));
        try testing.expectEqual(status.forClient(false), msg.fullRcode());
    }
}

test "W01 ordinary high-bit TTL is zero without altering OPT; age applies after negative TTL selection" {
    var buf: [128]u8 = undefined;
    const len = makeOneAnswerMessage(&buf, wire.type_a, "\xc0\x00\x02\x01", null);
    writeU32At(&buf, 22, 0x80000001);
    writeU16At(&buf, 10, 1);
    const opt = "\x00\x00\x29\x04\xd0\x80\xff\x80\x01\x00\x00";
    @memcpy(buf[len..][0..opt.len], opt);
    var msg = try wire.decodeMessage(testing.allocator, buf[0 .. len + opt.len]);
    defer msg.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0), msg.answers[0].ttl);
    var out: [128]u8 = undefined;
    const n = try wire.encodeMessageInto(&msg, &out);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00", out[22..26]);
    try testing.expectEqualSlices(u8, opt, out[len..n]);
    try testing.expectEqual(@as(u32, 0x7fffffff), wire.effectiveTtl(0x7fffffff));
    try testing.expectEqual(@as(u32, 0), wire.negativeTtl(0x80000001, 60));
    for ([_]u32{ 60, 120 }) |ttl| {
        const minimum = 180 - ttl;
        const effective = wire.negativeTtl(ttl, minimum);
        try testing.expectEqual(@as(u32, 60), effective);
        try testing.expectEqual(@as(u32, 5), wire.remainingTtl(effective, 55));
        try testing.expectEqual(@as(u32, 1), wire.remainingTtl(effective, 59));
        try testing.expectEqual(@as(u32, 0), wire.remainingTtl(effective, 60));
        try testing.expectEqual(@as(u32, 0), wire.remainingTtl(effective, std.math.maxInt(u64)));
    }
    // Uncompressed SOA still supports existing raw producers and consumers.
    const raw = "\x00\x00" ++ soa_timers;
    const soa_len = makeOneAnswerMessage(&buf, wire.type_soa, raw, null);
    writeU32At(&buf, 22, 120);
    var cold = try roundTripOracle(buf[0..soa_len], true);
    defer cold.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 120), cold.answers[0].ttl);
    try testing.expectEqualSlices(u8, raw, cold.answers[0].data.unknown);
    try testing.expectEqual(@as(u32, 60), (try cold.answers[0].soa()).minimum);
}

test "W01 root 63-octet label 127 labels and 255-octet wire boundaries" {
    const a63: [63]u8 = @splat('a');
    const b63: [63]u8 = @splat('b');
    const c63: [63]u8 = @splat('c');
    const d61: [61]u8 = @splat('d');
    const d62: [62]u8 = @splat('d');
    const a64: [64]u8 = @splat('a');
    const max_text = a63 ++ "." ++ b63 ++ "." ++ c63 ++ "." ++ d61 ++ ".";
    const too_long_text = a63 ++ "." ++ b63 ++ "." ++ c63 ++ "." ++ d62 ++ ".";

    const root = try wire.Name.parse(".");
    try testing.expect(root.isRoot());
    try testing.expectEqual(@as(usize, 1), try root.wireLen());

    const label63_text = a63 ++ ".example.";
    const label63 = try wire.Name.parse(label63_text[0..]);
    try testing.expectEqual(@as(usize, 73), try label63.wireLen());
    try testing.expectError(error.LabelTooLong, wire.Name.parse(a64 ++ ".example."));

    const max_name = try wire.Name.parse(max_text[0..]);
    try testing.expectEqual(@as(usize, 255), try max_name.wireLen());
    try testing.expectError(error.NameTooLong, wire.Name.parse(too_long_text[0..]));
    for ([_]usize{ 0, 1 }) |trim| {
        const canonical = try types.BoundedDomain.initCanonical(max_text[0 .. max_text.len - trim]);
        try testing.expectEqualStrings(max_name.asSlice(), canonical.slice());
        try testing.expectError(error.NameTooLong, types.BoundedDomain.initCanonical(too_long_text[0 .. too_long_text.len - trim]));
    }
    try testing.expectError(error.LabelTooLong, types.BoundedDomain.initCanonical(a64 ++ ".example."));
    try testing.expectError(error.EmptyName, types.BoundedDomain.initCanonical("."));

    const allocator = testing.allocator;
    const question = wire.Question{
        .name = max_name,
        .original_name = max_name,
        .qtype = wire.type_aaaa,
        .qclass = wire.class_in,
    };
    const msg = wire.Message{
        .header = .{ .id = 0x0102, .flags = 0x0100 },
        .question = question,
    };
    const encoded = try wire.encodeMessageAlloc(allocator, &msg, wire.max_message_len);
    defer allocator.free(encoded);
    try testing.expectEqual(@as(usize, wire.header_len + 255 + 4), encoded.len);
    try testing.expectEqual(@as(u8, 63), encoded[12]);
    try testing.expectEqual(@as(u8, 63), encoded[12 + 64]);
    try testing.expectEqual(@as(u8, 63), encoded[12 + 128]);
    try testing.expectEqual(@as(u8, 61), encoded[12 + 192]);
    try testing.expectEqual(@as(u8, 0), encoded[12 + 254]);

    var decoded = try wire.decodeQuery(allocator, encoded);
    defer decoded.deinit(allocator);
    try testing.expectEqual(@as(usize, 255), try decoded.question.?.name.wireLen());
    try testing.expectEqualStrings(max_text[0..], decoded.question.?.name.asSlice());

    var text127: [254]u8 = undefined;
    var pos: usize = 0;
    while (pos < text127.len) : (pos += 2) {
        text127[pos] = 'x';
        text127[pos + 1] = '.';
    }
    const name127 = try wire.Name.parse(text127[0..]);
    try testing.expectEqual(@as(usize, 255), try name127.wireLen());
}

// ---------------------------------------------------------------------------
// W02: rejection, bounds, compression and malformed inputs
// ---------------------------------------------------------------------------

test "W02 rejects every truncated header length and oversized message" {
    var header: [wire.header_len]u8 = @splat(0);
    var len: usize = 0;
    while (len < wire.header_len) : (len += 1) {
        try expectDecodeError(error.TruncatedHeader, header[0..len]);
    }

    const allocator = testing.allocator;
    const oversized = try allocator.alloc(u8, wire.max_message_len + 1);
    defer allocator.free(oversized);
    @memset(oversized, 0);
    try expectDecodeError(error.MessageTooLarge, oversized);
}

test "W02 rejects bad A AAAA TXT SRV HTTPS and unknown lengths" {
    var buf: [128]u8 = undefined;

    var len = makeOneAnswerMessage(&buf, wire.type_a, &[_]u8{ 1, 2, 3 }, null);
    try expectDecodeError(error.InvalidRdataLength, buf[0..len]);

    const zero15: [15]u8 = @splat(0);
    len = makeOneAnswerMessage(&buf, wire.type_aaaa, &zero15, null);
    try expectDecodeError(error.InvalidRdataLength, buf[0..len]);

    len = makeOneAnswerMessage(&buf, wire.type_txt, &[_]u8{ 5, 'h', 'i' }, null);
    try expectDecodeError(error.InvalidTxt, buf[0..len]);

    len = makeOneAnswerMessage(&buf, wire.type_txt, &[_]u8{}, null);
    try expectDecodeError(error.InvalidTxt, buf[0..len]);

    const zero6: [6]u8 = @splat(0);
    len = makeOneAnswerMessage(&buf, wire.type_srv, &zero6, null);
    try expectDecodeError(error.InvalidSrv, buf[0..len]);

    len = makeOneAnswerMessage(&buf, wire.type_srv, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 }, null);
    try expectDecodeError(error.InvalidSrv, buf[0..len]);

    len = makeOneAnswerMessage(&buf, wire.type_https, &[_]u8{ 0, 1 }, null);
    try expectDecodeError(error.InvalidHttps, buf[0..len]);

    len = makeOneAnswerMessage(&buf, wire.type_https, &[_]u8{ 0, 1, 0, 0, 1, 0, 5, 1 }, null);
    try expectDecodeError(error.InvalidHttps, buf[0..len]);

    len = makeOneAnswerMessage(&buf, 65000, &[_]u8{ 1, 2, 3 }, 4);
    try expectDecodeError(error.TruncatedMessage, buf[0..len]);
}

test "W02 rejects truncated and trailing bytes in CNAME and PTR names" {
    var buf: [128]u8 = undefined;

    var len = makeOneAnswerMessage(&buf, wire.type_cname, &[_]u8{ 0, 0 }, null);
    try expectDecodeError(error.InvalidRdataLength, buf[0..len]);

    len = makeOneAnswerMessage(&buf, wire.type_cname, &[_]u8{ 1, 'a' }, null);
    try expectDecodeError(error.TruncatedName, buf[0..len]);

    len = makeOneAnswerMessage(&buf, wire.type_ptr, &[_]u8{ 3, 'a', 'b' }, null);
    try expectDecodeError(error.TruncatedName, buf[0..len]);
}

test "W02 rejects malformed NS MX SOA and names crossing RDLENGTH" {
    var buf: [128]u8 = undefined;
    // makeOneAnswerMessage places the first RDATA byte at offset 28.
    for ([_]struct { rtype: u16, raw: []const u8, expected: anyerror, length: ?u16 = null }{
        .{ .rtype = 2, .raw = "", .expected = error.InvalidRdataLength },
        .{ .rtype = 2, .raw = "\xc0", .expected = error.TruncatedName },
        .{ .rtype = 2, .raw = "\xc0\xff", .expected = error.InvalidCompressionPointer },
        .{ .rtype = 2, .raw = "\xc0\x1e\x00", .expected = error.CompressionCycle },
        .{ .rtype = 2, .raw = "\x01x\xc0\x1c", .expected = error.CompressionCycle },
        .{ .rtype = 2, .raw = "\x00\x00", .expected = error.InvalidRdataLength },
        .{ .rtype = 15, .raw = "\x01", .expected = error.InvalidRdataLength },
        .{ .rtype = 15, .raw = "\x00\x01", .expected = error.InvalidRdataLength },
        .{ .rtype = 15, .raw = "\x00\x01\xc0\x0c", .length = 3, .expected = error.TruncatedName },
        .{ .rtype = 15, .raw = "\x00\x01\x00\x00", .expected = error.InvalidRdataLength },
        .{ .rtype = 6, .raw = "\x02xy\x00\x00" ++ soa_timers, .length = 2, .expected = error.TruncatedName },
        .{ .rtype = 6, .raw = "\x00\xc0\x0c" ++ soa_timers, .length = 2, .expected = error.TruncatedName },
        .{ .rtype = 6, .raw = "\x00\xc0\x1d" ++ soa_timers, .expected = error.CompressionCycle },
        .{ .rtype = 6, .raw = "\x00\xc0\x1f" ++ soa_timers, .expected = error.CompressionCycle },
        .{ .rtype = 6, .raw = "\x00\x00" ++ soa_timers[0..19], .expected = error.InvalidRdataLength },
        .{ .rtype = 6, .raw = "\x00\x00" ++ soa_timers ++ "\x00", .expected = error.InvalidRdataLength },
        .{ .rtype = 6, .raw = "\x00\x00" ++ soa_timers, .length = 23, .expected = error.TruncatedMessage },
        .{ .rtype = 14, .raw = "\x00", .expected = error.TruncatedName },
        .{ .rtype = 33, .raw = "\x00\x00\x00\x00\x00\x35\xc0\x0c", .expected = error.CompressionNotAllowed },
        .{ .rtype = 36, .raw = "\x00\x01\xc0\x0c", .expected = error.CompressionNotAllowed },
        .{ .rtype = 39, .raw = "\x01x\xc0\x0c", .expected = error.CompressionNotAllowed },
        .{ .rtype = 46, .raw = soa_timers[0..18] ++ "\xc0\x0c\xff", .expected = error.CompressionNotAllowed },
        .{ .rtype = 47, .raw = "\xc0\x0c\x00\x01\x40", .expected = error.CompressionNotAllowed },
        .{ .rtype = 65, .raw = "\x00\x01\xc0\x0c", .expected = error.CompressionNotAllowed },
    }) |case| {
        const len = makeOneAnswerMessage(&buf, case.rtype, case.raw, case.length);
        try expectDecodeError(case.expected, buf[0..len]);
    }

    // Standalone opaque SOA data has no packet to resolve pointers against.
    const answers = [_]wire.Record{.{
        .name = wire.Name.initRoot(),
        .rtype = wire.type_soa,
        .data = .{ .unknown = "\x00\xc0\x0c" ++ soa_timers },
    }};
    try testing.expectError(error.InvalidRdataLength, wire.encodeMessageInto(&.{ .answers = &answers }, &buf));
}

test "W02 response question matching checks QR opcode canonical name type and class before dispatch" {
    var response = "\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x01X\x00\x00\x01\x00\x01".*;
    try testing.expectError(error.NotAQuery, wire.queryQuestion(&response));
    const query = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01";
    const expected = try wire.queryQuestion(query);
    try testing.expectEqualStrings("x.", expected.name.asSlice());
    try testing.expectError(error.TruncatedMessage, wire.queryQuestion(query[0..18]));
    try testing.expect(wire.matchesResponseQuestion(&response, &expected));
    try testing.expect(!wire.matchesResponseQuestion(response[0..18], &expected));
    for ([_]usize{ 2, 2, 5, 13, 16, 18 }, [_]u8{ 0x80, 8, 1, 1, 1, 2 }) |index, mask| {
        response[index] ^= mask;
        try testing.expect(!wire.matchesResponseQuestion(&response, &expected));
        response[index] ^= mask;
    }
}

test "W02 rejects out-of-bounds header self forward and RDATA compression pointers" {
    var buf: [32]u8 = undefined;

    makeHeader(&buf, 1, 0, 1, 0, 0, 0);
    buf[12] = 0xC0;
    buf[13] = 0xFF;
    try expectDecodeError(error.InvalidCompressionPointer, buf[0..14]);

    buf[12] = 0xC0;
    buf[13] = 0x00;
    try expectDecodeError(error.InvalidCompressionPointer, buf[0..14]);

    buf[12] = 0xC0;
    buf[13] = 0x0C;
    try expectDecodeError(error.CompressionCycle, buf[0..14]);

    buf[12] = 0xC0;
    buf[13] = 0x10;
    @memset(buf[14..18], 0);
    try expectDecodeError(error.CompressionCycle, buf[0..18]);

    buf[12] = 0xC0;
    try expectDecodeError(error.TruncatedName, buf[0..13]);

    var rr_buf: [64]u8 = undefined;
    const len = makeOneAnswerMessage(&rr_buf, wire.type_cname, &[_]u8{ 0xC0, 0x1C }, null);
    try expectDecodeError(error.CompressionCycle, rr_buf[0..len]);
}

test "W02 compression traversal allows 128 jumps and rejects 129" {
    var buf: [512]u8 = undefined;
    const allocator = testing.allocator;

    const valid_len = makePointerChainMessage(&buf, 127); // 127 + owner = 128 jumps
    var msg = try wire.decodeMessage(allocator, buf[0..valid_len]);
    defer msg.deinit(allocator);
    try testing.expectEqual(@as(usize, 2), msg.answers.len);
    try testing.expect(msg.answers[1].name.isRoot());

    const invalid_len = makePointerChainMessage(&buf, 128); // 129 jumps
    try expectDecodeError(error.TooManyCompressionPointers, buf[0..invalid_len]);
}

test "W02 rejects reserved labels truncated labels invalid bytes and overlong expanded names" {
    var buf: [300]u8 = undefined;

    makeHeader(&buf, 1, 0, 1, 0, 0, 0);
    buf[12] = 0x40;
    try expectDecodeError(error.InvalidLabelType, buf[0..13]);
    buf[12] = 0x80;
    try expectDecodeError(error.InvalidLabelType, buf[0..13]);

    buf[12] = 3;
    buf[13] = 'a';
    buf[14] = 'b';
    try expectDecodeError(error.TruncatedName, buf[0..15]);

    buf[12] = 1;
    buf[13] = 'a';
    try expectDecodeError(error.TruncatedName, buf[0..14]);

    buf[12] = 3;
    buf[13] = 'a';
    buf[14] = '.';
    buf[15] = 'b';
    buf[16] = 0;
    try expectDecodeError(error.InvalidNameByte, buf[0..17]);

    makeHeader(&buf, 1, 0, 1, 0, 0, 0);
    var pos: usize = wire.header_len;
    const lengths = [_]usize{ 63, 63, 63, 62 };
    for (lengths, 0..) |label_len, label_index| {
        buf[pos] = @intCast(label_len);
        pos += 1;
        var i: usize = 0;
        while (i < label_len) : (i += 1) {
            buf[pos] = @intCast('a' + label_index);
            pos += 1;
        }
    }
    buf[pos] = 0;
    pos += 1;
    writeU16At(&buf, pos, wire.type_a);
    pos += 2;
    writeU16At(&buf, pos, wire.class_in);
    pos += 2;
    try expectDecodeError(error.NameTooLong, buf[0..pos]);
}

test "W02 rejects invalid counts multiple questions and trailing data" {
    var buf: [64]u8 = undefined;

    makeHeader(&buf, 1, 0, 2, 0, 0, 0);
    try expectDecodeError(error.MultipleQuestions, buf[0..12]);

    makeHeader(&buf, 1, 0, 0, 513, 0, 0);
    try expectDecodeError(error.TooManyRecords, buf[0..12]);

    makeHeader(&buf, 1, 0, 0, 512, 512, 1);
    try expectDecodeError(error.TooManyRecords, buf[0..12]);

    makeHeader(&buf, 1, 0x8000, 1, 1, 0, 0);
    buf[12] = 0;
    writeU16At(&buf, 13, wire.type_a);
    writeU16At(&buf, 15, wire.class_in);
    try expectDecodeError(error.InvalidCounts, buf[0..17]);

    makeHeader(&buf, 1, 0x8000, 0, 1, 0, 0);
    buf[12] = 0;
    writeU16At(&buf, 13, wire.type_a);
    writeU16At(&buf, 15, wire.class_in);
    writeU32At(&buf, 17, 0);
    writeU16At(&buf, 21, 1); // one RDATA byte declared but absent
    try expectDecodeError(error.TruncatedMessage, buf[0..23]);

    makeHeader(&buf, 1, 0x8000, 0, 0, 0, 0);
    buf[12] = 0;
    try expectDecodeError(error.TrailingBytes, buf[0..13]);

    const allocator = testing.allocator;
    makeHeader(&buf, 1, 0, 0, 0, 0, 0);
    try testing.expectError(error.InvalidQuestionCount, wire.decodeQuery(allocator, buf[0..12]));

    makeHeader(&buf, 1, 0x8000, 1, 0, 0, 0);
    buf[12] = 0;
    writeU16At(&buf, 13, wire.type_a);
    writeU16At(&buf, 15, wire.class_in);
    try testing.expectError(error.NotAQuery, wire.decodeQuery(allocator, buf[0..17]));
}

test "W02 rejects misplaced non-root duplicate and malformed OPT records" {
    var buf: [128]u8 = undefined;

    // OPT in the answer section.
    makeHeader(&buf, 1, 0x8000, 0, 1, 0, 0);
    var pos: usize = 12;
    buf[pos] = 0;
    pos += 1;
    writeU16At(&buf, pos, wire.type_opt);
    pos += 2;
    writeU16At(&buf, pos, 1232);
    pos += 2;
    writeU32At(&buf, pos, 0);
    pos += 4;
    writeU16At(&buf, pos, 0);
    pos += 2;
    try expectDecodeError(error.MisplacedOpt, buf[0..pos]);

    // Non-root OPT owner.
    makeHeader(&buf, 1, 0x8000, 0, 0, 0, 1);
    pos = 12;
    buf[pos] = 1;
    buf[pos + 1] = 'x';
    buf[pos + 2] = 0;
    pos += 3;
    writeU16At(&buf, pos, wire.type_opt);
    pos += 2;
    writeU16At(&buf, pos, 1232);
    pos += 2;
    writeU32At(&buf, pos, 0);
    pos += 4;
    writeU16At(&buf, pos, 0);
    pos += 2;
    try expectDecodeError(error.InvalidEdns, buf[0..pos]);

    // Two OPT records.
    makeHeader(&buf, 1, 0x8000, 0, 0, 0, 2);
    pos = 12;
    var i: usize = 0;
    while (i < 2) : (i += 1) {
        buf[pos] = 0;
        pos += 1;
        writeU16At(&buf, pos, wire.type_opt);
        pos += 2;
        writeU16At(&buf, pos, 1232);
        pos += 2;
        writeU32At(&buf, pos, 0);
        pos += 4;
        writeU16At(&buf, pos, 0);
        pos += 2;
    }
    try expectDecodeError(error.DuplicateOpt, buf[0..pos]);

    // Caller-constructed options must also be rejected before sanitization,
    // including an otherwise valid TLV sequence longer than RDLENGTH allows.
    const oversized: [65536]u8 = @splat(0);
    for ([_][]const u8{ "\x00\x0a\x00", "\x00\x0a\x00\x02x", &oversized }) |raw| {
        const opt = wire.Edns{ .options = raw };
        try testing.expect(!opt.optionsValid());
    }

    // Option value length overruns its RDATA.
    makeHeader(&buf, 1, 0x8000, 0, 0, 0, 1);
    pos = 12;
    buf[pos] = 0;
    pos += 1;
    writeU16At(&buf, pos, wire.type_opt);
    pos += 2;
    writeU16At(&buf, pos, 1232);
    pos += 2;
    writeU32At(&buf, pos, 0);
    pos += 4;
    writeU16At(&buf, pos, 4);
    pos += 2;
    buf[pos] = 0;
    buf[pos + 1] = 10;
    buf[pos + 2] = 0;
    buf[pos + 3] = 1;
    pos += 4;
    try expectDecodeError(error.InvalidEdns, buf[0..pos]);
    writeU16At(&buf, pos - 6, 3);
    try expectDecodeError(error.InvalidEdns, buf[0 .. pos - 1]);
    writeU16At(&buf, pos - 6, 5);
    try expectDecodeError(error.TruncatedMessage, buf[0..pos]);
}

test "W02 deterministic truncation mutation and random fuzz regression corpus has no leaks" {
    const valid_query = [_]u8{
        0xBE, 0xEF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 'w',  'w',  'w',  0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
        0x03, 'c',  'o',  'm',  0x00, 0x00, 0x01, 0x00, 0x01,
    };

    var prefix_len: usize = 0;
    while (prefix_len < valid_query.len) : (prefix_len += 1) {
        decodeAndFree(valid_query[0..prefix_len]);
    }

    var mutated: [valid_query.len]u8 = undefined;
    var byte_index: usize = 0;
    while (byte_index < valid_query.len) : (byte_index += 1) {
        var bit: u4 = 0;
        while (bit < 8) : (bit += 1) {
            @memcpy(mutated[0..], valid_query[0..]);
            mutated[byte_index] ^= @as(u8, 1) << @as(u3, @intCast(bit));
            decodeAndFree(mutated[0..]);
        }
    }

    var random: [128]u8 = undefined;
    var state: u32 = 0xC0FFEE01;
    var iteration: usize = 0;
    while (iteration < 1000) : (iteration += 1) {
        state = state *% 1_664_525 +% 1_013_904_223;
        const len: usize = @intCast(state % random.len);
        for (random[0..len]) |*byte| {
            state = state *% 1_664_525 +% 1_013_904_223;
            byte.* = @truncate(state >> 16);
        }
        decodeAndFree(random[0..len]);
    }
}

// ---------------------------------------------------------------------------
// W03: TCP framing, bounded writes, UDP truncation and TCP retry
// ---------------------------------------------------------------------------

test "W03 TCP split prefix and fragmented payload never expose a partial frame" {
    const allocator = testing.allocator;
    var decoder = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 1000 });
    defer decoder.deinit();

    const payload = "hello-dns";
    var framed: [64]u8 = undefined;
    const frame_len = try wire.writeTcpFrame(payload, &framed);

    try expectNeedMore(try decoder.feed(framed[0..1], 0));
    try testing.expectEqual(@as(usize, 1), decoder.consumed);
    try expectNeedMore(try decoder.feed(framed[1..2], 10));
    try testing.expectEqual(@as(usize, 1), decoder.consumed);

    var offset: usize = 2;
    while (offset < frame_len - 1) : (offset += 1) {
        try expectNeedMore(try decoder.feed(framed[offset .. offset + 1], 20 + offset));
        try testing.expectEqual(@as(usize, 1), decoder.consumed);
    }
    try expectFrame(try decoder.feed(framed[frame_len - 1 .. frame_len], 100), payload);
    try testing.expectEqual(@as(usize, 1), decoder.consumed);
    try testing.expectError(error.PreviousFrameNotConsumed, decoder.feed(&[_]u8{}, 101));
    decoder.release();
    try decoder.finish();
}

test "W03 TCP pipelined frames preserve frame boundaries and leftovers" {
    const allocator = testing.allocator;
    var decoder = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 1000 });
    defer decoder.deinit();

    var stream: [64]u8 = undefined;
    const first_len = try wire.writeTcpFrame("one", stream[0..]);
    const second_len = try wire.writeTcpFrame("two-two", stream[first_len..]);
    const total = first_len + second_len;

    try expectFrame(try decoder.feed(stream[0..total], 0), "one");
    const first_consumed = decoder.consumed;
    try testing.expectEqual(first_len, first_consumed);
    decoder.release();

    try expectFrame(try decoder.feed(stream[first_consumed..total], 1), "two-two");
    try testing.expectEqual(second_len, decoder.consumed);
    decoder.release();
    try decoder.finish();
}

test "W03 TCP truncated stalled empty and oversized frames are rejected" {
    const allocator = testing.allocator;
    var framed: [16]u8 = undefined;
    const frame_len = try wire.writeTcpFrame("abc", &framed);

    var fresh = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 100 });
    defer fresh.deinit();
    try fresh.finish();

    var prefix_only = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 100 });
    defer prefix_only.deinit();
    try expectNeedMore(try prefix_only.feed(framed[0..2], 0));
    try testing.expectError(error.TruncatedFrame, prefix_only.finish());

    var payload_partial = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 100 });
    defer payload_partial.deinit();
    try expectNeedMore(try payload_partial.feed(framed[0 .. frame_len - 1], 0));
    try testing.expectError(error.TruncatedFrame, payload_partial.finish());

    var empty = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 100 });
    defer empty.deinit();
    try testing.expectError(error.EmptyFrame, empty.feed(&[_]u8{ 0, 0 }, 0));
    try empty.finish();

    var oversized = try wire.TcpFrameDecoder.init(allocator, .{ .max_frame_len = 4, .stall_timeout_ms = 100 });
    defer oversized.deinit();
    try testing.expectError(error.FrameTooLarge, oversized.feed(&[_]u8{ 0, 5 }, 0));

    try testing.expectError(error.InvalidFrameLimit, wire.TcpFrameDecoder.init(allocator, .{ .max_frame_len = 0 }));
    try testing.expectError(error.InvalidFrameLimit, wire.TcpFrameDecoder.init(allocator, .{ .max_frame_len = wire.max_message_len + 1 }));
    try testing.expectError(error.InvalidTimeout, wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 0 }));
}

test "W03 TCP stall boundary and continued progress" {
    const allocator = testing.allocator;

    var stalled = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 100 });
    defer stalled.deinit();
    try expectNeedMore(try stalled.feed(&[_]u8{0}, 1000));
    try testing.expectError(error.StalledPeer, stalled.feed(&[_]u8{}, 1100));

    var progressing = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 100 });
    defer progressing.deinit();
    try expectNeedMore(try progressing.feed(&[_]u8{0}, 1000));
    try expectNeedMore(try progressing.feed(&[_]u8{3}, 1099));
    try expectFrame(try progressing.feed("abc", 1198), "abc");
    progressing.release();
    try progressing.finish();

    var backwards = try wire.TcpFrameDecoder.init(allocator, .{ .stall_timeout_ms = 100 });
    defer backwards.deinit();
    try expectNeedMore(try backwards.feed(&[_]u8{0}, 100));
    try testing.expectError(error.StalledPeer, backwards.feed(&[_]u8{}, 99));
}

test "W03 TCP writes are bounded and atomic on error" {
    var out: [5]u8 = @splat(0);
    const written = try wire.writeTcpFrame("abc", &out);
    try testing.expectEqual(@as(usize, 5), written);
    try testing.expectEqualSlices(u8, &[_]u8{ 0, 3, 'a', 'b', 'c' }, &out);

    var short: [4]u8 = @splat(0xAA);
    try testing.expectError(error.OutputTooSmall, wire.writeTcpFrame("abc", &short));
    const expected_short: [4]u8 = @splat(0xAA);
    try testing.expectEqualSlices(u8, &expected_short, &short);

    var untouched: [2]u8 = @splat(0x55);
    try testing.expectError(error.EmptyFrame, wire.writeTcpFrame(&[_]u8{}, &untouched));
    try testing.expectEqualSlices(u8, &[_]u8{ 0x55, 0x55 }, &untouched);

    const allocator = testing.allocator;
    const oversized = try allocator.alloc(u8, wire.max_message_len + 1);
    defer allocator.free(oversized);
    @memset(oversized, 0);
    try testing.expectError(error.FrameTooLarge, wire.writeTcpFrame(oversized, &untouched));

    const prefix = wire.tcpLengthPrefix(0x1234);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0x34 }, prefix[0..]);
    try testing.expectEqual(@as(u16, 0x1234), wire.tcpLengthFromPrefix(prefix));
}

test "W03 UDP truncation marks TC preserves question and drives TCP retry" {
    const allocator = testing.allocator;
    const canonical = try wire.Name.parse("www.example.com.");
    const original = try wire.Name.parsePreserveCase("WWW.Example.COM.");

    var records: [40]wire.Record = undefined;
    var i: usize = 0;
    while (i < records.len) : (i += 1) {
        records[i] = .{
            .name = canonical,
            .rtype = wire.type_a,
            .class = wire.class_in,
            .ttl = 60,
            .data = .{ .a = .{ 192, 0, 2, @intCast(i + 1) } },
        };
    }

    const options = [_]u8{ 0, 10, 0, 1, 0xAA };
    const msg = wire.Message{
        .header = .{ .id = 0xBEEF, .flags = 0x8180 },
        .question = .{
            .name = canonical,
            .original_name = original,
            .qtype = wire.type_a,
            .qclass = wire.class_in,
        },
        .answers = records[0..],
        .edns = .{
            .udp_payload_size = 1232,
            .flags = wire.edns_flag_do,
            .options = options[0..],
        },
    };

    try testing.expectError(error.UdpBudgetTooSmall, wire.encodeUdpResponse(allocator, &msg, 8));

    const truncated = try wire.encodeUdpResponse(allocator, &msg, 512);
    defer allocator.free(truncated.bytes);
    try testing.expect(truncated.truncated);
    try testing.expect(truncated.bytes.len <= 512);

    var decoded_truncated = try wire.decodeMessage(allocator, truncated.bytes);
    defer decoded_truncated.deinit(allocator);
    try testing.expectEqual(@as(u16, 0xBEEF), decoded_truncated.header.id);
    try testing.expect(decoded_truncated.header.tc());
    try testing.expectEqual(@as(usize, 0), decoded_truncated.answers.len);
    try testing.expectEqual(@as(usize, 0), decoded_truncated.additionals.len);
    try testing.expectEqualStrings("WWW.Example.COM.", decoded_truncated.question.?.original_name.asSlice());
    try testing.expect(decoded_truncated.edns.?.doBit());
    try testing.expectEqual(@as(usize, 0), decoded_truncated.edns.?.options.len);
    try testing.expect(wire.shouldRetryOverTcp(&decoded_truncated));
    try testing.expect(wire.shouldRetryOverTcpFlags(decoded_truncated.header.flags));

    const full = try wire.encodeUdpResponse(allocator, &msg, 4096);
    defer allocator.free(full.bytes);
    try testing.expect(!full.truncated);
    var decoded_full = try wire.decodeMessage(allocator, full.bytes);
    defer decoded_full.deinit(allocator);
    try testing.expectEqual(@as(usize, 40), decoded_full.answers.len);
    try testing.expect(!decoded_full.header.tc());
    try testing.expect(!wire.shouldRetryOverTcp(&decoded_full));
    try testing.expect(!wire.shouldRetryOverTcpFlags(decoded_full.header.flags));
}

test "W03 UDP exact budget boundary never returns partial serialization" {
    const allocator = testing.allocator;
    const name = try wire.Name.parse("example.com.");
    const answers = [_]wire.Record{.{
        .name = name,
        .rtype = wire.type_a,
        .ttl = 60,
        .data = .{ .a = .{ 192, 0, 2, 1 } },
    }};
    const msg = wire.Message{
        .header = .{ .id = 7, .flags = 0x8000 },
        .question = .{ .name = name, .original_name = name, .qtype = wire.type_a },
        .answers = answers[0..],
    };

    const full = try wire.encodeMessageAlloc(allocator, &msg, wire.max_message_len);
    defer allocator.free(full);
    try testing.expectError(error.MessageTooLarge, wire.encodeMessageAlloc(allocator, &msg, full.len - 1));

    var out: [16]u8 = undefined;
    try testing.expectError(error.NoSpace, wire.encodeMessageInto(&msg, &out));

    const at_budget = try wire.encodeUdpResponse(allocator, &msg, full.len);
    defer allocator.free(at_budget.bytes);
    try testing.expect(!at_budget.truncated);
    try testing.expectEqualSlices(u8, full, at_budget.bytes);

    const below_budget = try wire.encodeUdpResponse(allocator, &msg, full.len - 1);
    defer allocator.free(below_budget.bytes);
    try testing.expect(below_budget.truncated);
    var decoded = try wire.decodeMessage(allocator, below_budget.bytes);
    defer decoded.deinit(allocator);
    try testing.expect(decoded.header.tc());
    try testing.expectEqual(@as(usize, 0), decoded.answers.len);
}
