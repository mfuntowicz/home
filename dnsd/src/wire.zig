//! Bounded DNS wire codec and TCP/UDP framing helpers for dnsd.
//!
//! Pure, host-portable logic: no sockets, clocks, filesystem or logging. Names
//! are represented internally as canonical ASCII-lowercase dotted text with a
//! trailing dot ("." is the root). Decoded questions retain their original
//! spelling in `Question.original_name` so replies can echo the client's case.
//!
//! Decoding is deliberately strict: compressed names may only point backwards
//! into the message (offset >= 12), traversal and expanded lengths are capped,
//! production/test message sizes are bounded at 65_535 octets, and all
//! allocations are owned by the returned `Message` (call `deinit` once).

const std = @import("std");
const Allocator = std.mem.Allocator;

// ---------------------------------------------------------------------------
// Limits and constants
// ---------------------------------------------------------------------------

pub const header_len: usize = 12;
pub const max_message_len: usize = 65_535;
pub const max_name_wire_len: usize = 255;
pub const max_name_text_len: usize = max_name_wire_len - 1;
pub const max_label_len: usize = 63;
pub const max_labels: usize = 127;
pub const max_compression_jumps: usize = 128;
pub const max_compression_entries: usize = 128;
pub const max_questions: usize = 1;
pub const max_records_per_section: usize = 512;
pub const max_total_records: usize = 1024;
pub const min_record_wire_len: usize = 11;

pub const default_udp_payload_size: u16 = 512;
pub const min_udp_payload_size: u16 = 512;
pub const tcp_length_prefix_len: usize = 2;
pub const default_tcp_stall_timeout_ms: u64 = 5_000;

pub const type_a: u16 = 1;
pub const type_ns: u16 = 2;
pub const type_md: u16 = 3;
pub const type_mf: u16 = 4;
pub const type_cname: u16 = 5;
pub const type_soa: u16 = 6;
pub const type_mb: u16 = 7;
pub const type_mg: u16 = 8;
pub const type_mr: u16 = 9;
pub const type_ptr: u16 = 12;
pub const type_minfo: u16 = 14;
pub const type_mx: u16 = 15;
pub const type_txt: u16 = 16;
pub const type_rp: u16 = 17;
pub const type_afsdb: u16 = 18;
pub const type_rt: u16 = 21;
pub const type_nsap_ptr: u16 = 23;
pub const type_sig: u16 = 24;
pub const type_px: u16 = 26;
pub const type_aaaa: u16 = 28;
pub const type_nxt: u16 = 30;
pub const type_srv: u16 = 33;
pub const type_naptr: u16 = 35;
pub const type_kx: u16 = 36;
pub const type_dname: u16 = 39;
pub const type_opt: u16 = 41;
pub const type_rrsig: u16 = 46;
pub const type_nsec: u16 = 47;
pub const type_svcb: u16 = 64;
pub const type_https: u16 = 65;

pub const class_in: u16 = 1;
pub const class_ch: u16 = 3;
pub const class_hs: u16 = 4;
pub const class_any: u16 = 255;

pub const flag_qr: u16 = 0x8000;
pub const flag_aa: u16 = 0x0400;
pub const flag_tc: u16 = 0x0200;
pub const flag_rd: u16 = 0x0100;
pub const flag_ra: u16 = 0x0080;
pub const flag_z: u16 = 0x0040;
pub const flag_ad: u16 = 0x0020;
pub const flag_cd: u16 = 0x0010;

pub const edns_flag_do: u16 = 0x8000;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

pub const NameError = error{
    MissingTrailingDot,
    EmptyLabel,
    LabelTooLong,
    NameTooLong,
    TooManyLabels,
    InvalidNameByte,
};

pub const DecodeError = NameError || error{
    TruncatedHeader,
    TruncatedMessage,
    TruncatedName,
    InvalidLabelType,
    InvalidCompressionPointer,
    CompressionNotAllowed,
    /// A self, forward, or overlapping reference rather than a prior name.
    CompressionCycle,
    TooManyCompressionPointers,
    MultipleQuestions,
    InvalidQuestionCount,
    NotAQuery,
    TooManyRecords,
    InvalidCounts,
    TrailingBytes,
    InvalidRdataLength,
    InvalidTxt,
    InvalidSrv,
    InvalidHttps,
    InvalidEdns,
    DuplicateOpt,
    MisplacedOpt,
    MessageTooLarge,
} || Allocator.Error;

pub const EncodeError = NameError || error{
    RecordTypeMismatch,
    InvalidRdataLength,
    InvalidTxt,
    InvalidSrv,
    InvalidHttps,
    InvalidEdns,
    MisplacedOpt,
    TooManyRecords,
    MessageTooLarge,
    NoSpace,
} || Allocator.Error;

pub const UdpError = EncodeError || error{UdpBudgetTooSmall};

pub const TcpError = error{
    InvalidFrameLimit,
    InvalidTimeout,
    EmptyFrame,
    FrameTooLarge,
    TruncatedFrame,
    StalledPeer,
    OutputTooSmall,
    PreviousFrameNotConsumed,
} || Allocator.Error;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn asciiLower(ch: u8) u8 {
    return if (ch >= 'A' and ch <= 'Z') ch + 32 else ch;
}

fn readU16(bytes: []const u8, offset: usize) u16 {
    return (@as(u16, bytes[offset]) << 8) | @as(u16, bytes[offset + 1]);
}

fn readU32(bytes: []const u8, offset: usize) u32 {
    return (@as(u32, bytes[offset]) << 24) |
        (@as(u32, bytes[offset + 1]) << 16) |
        (@as(u32, bytes[offset + 2]) << 8) |
        @as(u32, bytes[offset + 3]);
}

/// RFC 2181 §8: this applies only to ordinary RR TTLs, not the OPT control
/// word, RRSIG fields, or any of the five integers in SOA RDATA.
pub fn effectiveTtl(ttl: u32) u32 {
    return if (ttl & 0x80000000 == 0) ttl else 0;
}

/// RFC 2308 §5: select the negative lifetime before aging a cached reply.
pub fn negativeTtl(soa_ttl: u32, minimum: u32) u32 {
    return @min(effectiveTtl(soa_ttl), minimum);
}

/// Subtract whole seconds of cache residence from an ordinary RR TTL.
pub fn remainingTtl(ttl: u32, elapsed_sec: u64) u32 {
    return @intCast(@as(u64, effectiveTtl(ttl)) -| elapsed_sec);
}

fn txtRdataValid(raw: []const u8) bool {
    if (raw.len == 0) return false;
    var pos: usize = 0;
    while (pos < raw.len) {
        const part_len: usize = raw[pos];
        pos += 1;
        if (part_len > raw.len - pos) return false;
        pos += part_len;
    }
    return pos == raw.len;
}

fn tlvsValid(raw: []const u8) bool {
    var pos: usize = 0;
    while (pos < raw.len) {
        if (raw.len - pos < 4) return false;
        const value_len: usize = readU16(raw, pos + 2);
        pos += 4;
        if (value_len > raw.len - pos) return false;
        pos += value_len;
    }
    return pos == raw.len;
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

pub const Name = struct {
    bytes: [max_name_wire_len]u8 = @splat(0),
    len: usize = 0,

    pub fn initRoot() Name {
        var name = Name{};
        name.bytes[0] = '.';
        name.len = 1;
        return name;
    }

    /// Parse dotted text and return the canonical lowercase form.
    pub fn parse(text: []const u8) NameError!Name {
        return parseName(text, false);
    }

    /// Parse dotted text preserving ASCII case (for echoing a question).
    pub fn parsePreserveCase(text: []const u8) NameError!Name {
        return parseName(text, true);
    }

    pub fn asSlice(self: *const Name) []const u8 {
        return self.bytes[0..self.len];
    }

    pub fn isRoot(self: *const Name) bool {
        return self.len == 1 and self.bytes[0] == '.';
    }

    pub fn eql(self: *const Name, other: *const Name) bool {
        return self.len == other.len and std.mem.eql(u8, self.asSlice(), other.asSlice());
    }

    pub fn canonicalized(self: *const Name) Name {
        var out = self.*;
        var i: usize = 0;
        while (i < out.len) : (i += 1) {
            out.bytes[i] = asciiLower(out.bytes[i]);
        }
        return out;
    }

    pub fn validateForEncoding(self: *const Name) NameError!void {
        return validateName(self);
    }

    pub fn wireLen(self: *const Name) NameError!usize {
        try validateName(self);
        if (self.isRoot()) return 1;
        return self.len + 1;
    }
};

fn parseName(text: []const u8, preserve_case: bool) NameError!Name {
    if (text.len == 0) return error.MissingTrailingDot;
    if (text[text.len - 1] != '.') return error.MissingTrailingDot;
    if (std.mem.eql(u8, text, ".")) return Name.initRoot();
    if (text.len > max_name_text_len) return error.NameTooLong;

    var out = Name{};
    var label_len: usize = 0;
    var labels: usize = 0;

    for (text, 0..) |ch, index| {
        if (ch == '.') {
            if (label_len == 0) return error.EmptyLabel;
            if (label_len > max_label_len) return error.LabelTooLong;
            labels += 1;
            if (labels > max_labels) return error.TooManyLabels;
            label_len = 0;
            out.bytes[index] = '.';
        } else {
            if (ch == 0) return error.InvalidNameByte;
            label_len += 1;
            out.bytes[index] = if (preserve_case) ch else asciiLower(ch);
        }
    }

    if (label_len != 0) return error.MissingTrailingDot;
    if (text.len + 1 > max_name_wire_len) return error.NameTooLong;
    out.len = text.len;
    return out;
}

fn validateName(name: *const Name) NameError!void {
    if (name.len == 0 or name.len > max_name_text_len) return error.NameTooLong;
    const text = name.bytes[0..name.len];
    if (text[name.len - 1] != '.') return error.MissingTrailingDot;
    if (name.len == 1) {
        if (text[0] != '.') return error.InvalidNameByte;
        return;
    }

    var label_len: usize = 0;
    var labels: usize = 0;
    for (text) |ch| {
        if (ch == '.') {
            if (label_len == 0) return error.EmptyLabel;
            if (label_len > max_label_len) return error.LabelTooLong;
            labels += 1;
            if (labels > max_labels) return error.TooManyLabels;
            label_len = 0;
        } else {
            if (ch == 0) return error.InvalidNameByte;
            label_len += 1;
        }
    }
    if (label_len != 0) return error.MissingTrailingDot;
    if (name.len + 1 > max_name_wire_len) return error.NameTooLong;
}

// ---------------------------------------------------------------------------
// Message model
// ---------------------------------------------------------------------------

/// The header carries only the low four bits. Capture this value before
/// replacing or discarding an upstream OPT record.
pub const FullRcode = enum(u12) {
    noerror = 0,
    formerr = 1,
    servfail = 2,
    nxdomain = 3,
    notimp = 4,
    refused = 5,
    badvers = 16,
    badmode = 19,
    badcookie = 23,
    _,

    pub fn fromParts(low: u4, extended: u8) FullRcode {
        return @fromBackingInt((@as(u12, extended) << 4) | low);
    }

    pub fn toU12(self: FullRcode) u12 {
        return @backingInt(self);
    }

    /// Status only; TC, provenance and TTL still need separate checks.
    pub fn isAnswerStatus(self: FullRcode) bool {
        return self == .noerror or self == .nxdomain;
    }

    /// dnsd does not forward upstream cookie context to its clients.
    pub fn forClient(self: FullRcode, has_edns: bool) FullRcode {
        if (self == .badcookie or (!has_edns and self.toU12() > 15)) return .servfail;
        return self;
    }
};

pub const Header = struct {
    id: u16 = 0,
    flags: u16 = 0,
    qdcount: u16 = 0,
    ancount: u16 = 0,
    nscount: u16 = 0,
    arcount: u16 = 0,

    fn setFlag(self: *Header, mask: u16, enabled: bool) void {
        if (enabled) {
            self.flags |= mask;
        } else {
            self.flags &= ~mask;
        }
    }

    pub fn qr(self: *const Header) bool {
        return (self.flags & flag_qr) != 0;
    }

    pub fn setQr(self: *Header, enabled: bool) void {
        self.setFlag(flag_qr, enabled);
    }

    pub fn opcode(self: *const Header) u4 {
        return @as(u4, @intCast((self.flags >> 11) & 0x000F));
    }

    pub fn setOpcode(self: *Header, value: u4) void {
        self.flags = (self.flags & ~@as(u16, 0x7800)) | (@as(u16, value) << 11);
    }

    pub fn aa(self: *const Header) bool {
        return (self.flags & flag_aa) != 0;
    }

    pub fn setAa(self: *Header, enabled: bool) void {
        self.setFlag(flag_aa, enabled);
    }

    pub fn tc(self: *const Header) bool {
        return (self.flags & flag_tc) != 0;
    }

    pub fn setTc(self: *Header, enabled: bool) void {
        self.setFlag(flag_tc, enabled);
    }

    pub fn rd(self: *const Header) bool {
        return (self.flags & flag_rd) != 0;
    }

    pub fn setRd(self: *Header, enabled: bool) void {
        self.setFlag(flag_rd, enabled);
    }

    pub fn ra(self: *const Header) bool {
        return (self.flags & flag_ra) != 0;
    }

    pub fn setRa(self: *Header, enabled: bool) void {
        self.setFlag(flag_ra, enabled);
    }

    pub fn z(self: *const Header) bool {
        return (self.flags & flag_z) != 0;
    }

    pub fn setZ(self: *Header, enabled: bool) void {
        self.setFlag(flag_z, enabled);
    }

    pub fn ad(self: *const Header) bool {
        return (self.flags & flag_ad) != 0;
    }

    pub fn setAd(self: *Header, enabled: bool) void {
        self.setFlag(flag_ad, enabled);
    }

    pub fn cd(self: *const Header) bool {
        return (self.flags & flag_cd) != 0;
    }

    pub fn setCd(self: *Header, enabled: bool) void {
        self.setFlag(flag_cd, enabled);
    }

    pub fn rcode(self: *const Header) u4 {
        return @as(u4, @intCast(self.flags & 0x000F));
    }

    pub fn setRcode(self: *Header, value: u4) void {
        self.flags = (self.flags & ~@as(u16, 0x000F)) | @as(u16, value);
    }
};

pub const Question = struct {
    /// Canonical lowercase name with trailing dot.
    name: Name = Name{},
    /// Original spelling from the wire question; used when echoing replies.
    original_name: Name = Name{},
    qtype: u16 = 0,
    qclass: u16 = class_in,

    /// Canonical DNS question identity, independent of the echoed spelling.
    pub fn eql(self: *const Question, other: *const Question) bool {
        return self.qtype == other.qtype and self.qclass == other.qclass and self.name.eql(&other.name);
    }
};

pub const Mx = struct {
    preference: u16,
    exchange: Name,
};

pub const Minfo = struct {
    rmailbx: Name,
    emailbx: Name,
};

pub const Soa = struct {
    mname: Name,
    rname: Name,
    serial: u32,
    refresh: u32,
    retry: u32,
    expire: u32,
    minimum: u32,
};

pub const Srv = struct {
    priority: u16,
    weight: u16,
    port: u16,
    target: Name,
};

pub const Https = struct {
    priority: u16,
    target: Name,
    /// Validated SvcParams bytes (key:u16, length:u16, value...).
    params: []const u8 = &.{},
};

pub const RData = union(enum) {
    a: [4]u8,
    aaaa: [16]u8,
    ns: Name,
    mx: Mx,
    /// MD, MF, MB, MG and MR each contain a single domain name.
    mail: Name,
    /// Two-name payloads are message-owned rather than inflating every RR.
    minfo: *const Minfo,
    soa: *const Soa,
    cname: Name,
    ptr: Name,
    /// Validated raw TXT RDATA including character-string length octets.
    txt: []const u8,
    srv: Srv,
    https: Https,
    /// Opaque RDATA, plus validated uncompressed SOA for raw SOA consumers.
    /// Use Record.soa() for either representation of an SOA.
    unknown: []const u8,
};

pub const Record = struct {
    name: Name,
    rtype: u16,
    class: u16 = class_in,
    ttl: u32 = 0,
    data: RData,

    /// Both decoded and caller-constructed SOAs must have two complete names
    /// followed by exactly five integers. Standalone bytes cannot use pointers.
    pub fn soa(self: *const Record) (DecodeError || error{RecordTypeMismatch})!Soa {
        if (self.rtype != type_soa) return error.RecordTypeMismatch;
        return switch (self.data) {
            .soa => |value| value.*,
            .unknown => |raw| (try parseSoa(raw, 0, false)).value,
            else => error.RecordTypeMismatch,
        };
    }

    /// Test a decoded authority SOA against the canonical terminal name,
    /// not necessarily the original question if aliases were followed.
    pub fn isSoaFor(self: *const Record, terminal: *const Name, qclass: u16) bool {
        if (self.rtype != type_soa or self.class != qclass) return false;
        if (self.name.isRoot()) return true;
        if (!std.mem.endsWith(u8, terminal.asSlice(), self.name.asSlice())) return false;
        const prefix_len = terminal.len - self.name.len;
        return prefix_len == 0 or terminal.bytes[prefix_len - 1] == '.';
    }
};

pub const Edns = struct {
    /// OPT CLASS field: requester or responder UDP payload size.
    udp_payload_size: u16 = default_udp_payload_size,
    ext_rcode: u8 = 0,
    version: u8 = 0,
    /// OPT lower TTL 16 bits; DO is bit 15 (`edns_flag_do`).
    flags: u16 = 0,
    /// Validated raw EDNS option TLVs (code:u16, length:u16, value...).
    options: []const u8 = &.{},

    /// Validate caller-supplied TLVs before stripping hop-by-hop options.
    pub fn optionsValid(self: *const Edns) bool {
        return self.options.len <= 0xFFFF and tlvsValid(self.options);
    }

    pub fn doBit(self: *const Edns) bool {
        return (self.flags & edns_flag_do) != 0;
    }

    pub fn setDoBit(self: *Edns, enabled: bool) void {
        if (enabled) {
            self.flags |= edns_flag_do;
        } else {
            self.flags &= ~edns_flag_do;
        }
    }
};

pub const Message = struct {
    header: Header = .{},
    question: ?Question = null,
    answers: []const Record = &.{},
    authorities: []const Record = &.{},
    additionals: []const Record = &.{},
    edns: ?Edns = null,

    _owned: bool = false,
    _owned_backing: []u8 = &.{},
    _owned_answers: []Record = &.{},
    _owned_authorities: []Record = &.{},
    _owned_additionals: []Record = &.{},
    _owned_name_data: std.heap.ArenaAllocator = undefined,

    pub fn fullRcode(self: *const Message) FullRcode {
        return FullRcode.fromParts(self.header.rcode(), if (self.edns) |opt| opt.ext_rcode else 0);
    }

    /// Never truncate an extended error into a base-header success or NXDOMAIN.
    pub fn setFullRcode(self: *Message, code: FullRcode) error{InvalidEdns}!void {
        const extended: u8 = @intCast(code.toU12() >> 4);
        if (self.edns) |*opt| {
            opt.ext_rcode = extended;
        } else if (extended != 0) {
            return error.InvalidEdns;
        }
        self.header.setRcode(@truncate(code.toU12()));
    }

    pub fn supportsEdnsVersion(self: *const Message) bool {
        return if (self.edns) |opt| opt.version == 0 else true;
    }

    /// Check the entire decoded response before dropping any records. RFC 3597
    /// §4 calls out legacy senders that compress these names; also treat the
    /// historical PTR-like NSAP-PTR conservatively. SRV is already decoded.
    /// Other unknown types must not use compression: apparent pointers in
    /// arbitrary binary fields are just data, not a reason to bypass caching.
    pub fn needsOriginalWire(self: *const Message) bool {
        for ([_][]const Record{ self.answers, self.authorities, self.additionals }) |section| {
            for (section) |*record| {
                if (record.data != .unknown) continue;
                switch (record.rtype) {
                    type_rp, type_afsdb, type_rt, type_nsap_ptr, type_sig, type_px, type_nxt, type_naptr => return true,
                    else => {},
                }
            }
        }
        return false;
    }

    /// For an admitted, decoded query only. Negotiate version 0 locally, echo
    /// the question, RD, CD and DO, never AD, options or upstream metadata.
    pub fn badversResponse(self: *const Message, udp_limit: u16) ?Message {
        const opt = self.edns orelse return null;
        if (opt.version == 0 or self.header.qr() or self.header.opcode() != 0) return null;
        return .{
            .header = .{
                .id = self.header.id,
                .flags = flag_qr | flag_ra | (self.header.flags & (flag_rd | flag_cd)),
                .qdcount = 1,
                .arcount = 1,
            },
            .question = self.question orelse return null,
            .edns = .{
                .udp_payload_size = @max(min_udp_payload_size, @min(udp_limit, opt.udp_payload_size)),
                .ext_rcode = 1,
                .flags = opt.flags & edns_flag_do,
            },
        };
    }

    /// Release storage owned by a successfully decoded message. Safe no-op for
    /// caller-constructed messages (which own no decoder allocations).
    pub fn deinit(self: *Message, allocator: Allocator) void {
        if (self._owned) {
            self._owned_name_data.deinit();
            if (self._owned_backing.len != 0) allocator.free(self._owned_backing);
            if (self._owned_answers.len != 0) allocator.free(self._owned_answers);
            if (self._owned_authorities.len != 0) allocator.free(self._owned_authorities);
            if (self._owned_additionals.len != 0) allocator.free(self._owned_additionals);
        }
        self.* = .{};
    }
};

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

const DecodedName = struct {
    name: Name,
    consumed: usize,
    compressed: bool,
};

const RecordSection = enum {
    answer,
    authority,
    additional,
};

const ParsedRecord = union(enum) {
    record: Record,
    opt: Edns,
};

const NameDecodeOptions = struct {
    preserve_case: bool = false,
    allow_compression: bool = true,
};

/// Each jump must reference an entire name preceding the current segment.
/// A pointer back into its own literal labels is a cycle, even if its offset
/// is below that of the pointer itself. Only source bytes count as consumed.
fn decodeNameAt(message: []const u8, start: usize, options: NameDecodeOptions) DecodeError!DecodedName {
    if (start >= message.len) return error.TruncatedName;

    var out = Name{};
    var out_len: usize = 0;
    var labels: usize = 0;
    var pos = start;
    var segment_start = start;
    var limit = message.len;
    var consumed: usize = 0;
    var jumped = false;
    var jumps: usize = 0;
    var expanded_wire: usize = 0;

    while (true) {
        if (pos >= limit) return if (jumped) error.CompressionCycle else error.TruncatedName;
        const length_byte = message[pos];

        if (length_byte == 0) {
            if (!jumped) consumed += 1;
            expanded_wire += 1;
            if (expanded_wire > max_name_wire_len) return error.NameTooLong;
            if (out_len == 0) {
                out.bytes[0] = '.';
                out_len = 1;
            }
            break;
        }

        const top_bits = length_byte & 0xC0;
        if (top_bits == 0xC0) {
            if (!options.allow_compression) return error.CompressionNotAllowed;
            if (pos + 1 >= limit) return error.TruncatedName;
            const pointer: usize = (@as(usize, length_byte & 0x3F) << 8) |
                @as(usize, message[pos + 1]);
            if (pointer < header_len or pointer >= message.len) return error.InvalidCompressionPointer;
            if (pointer >= segment_start) return error.CompressionCycle;
            if (jumps >= max_compression_jumps) return error.TooManyCompressionPointers;
            jumps += 1;
            if (!jumped) {
                consumed += 2;
                jumped = true;
            }
            limit = segment_start;
            segment_start = pointer;
            pos = pointer;
            continue;
        }

        if (top_bits != 0) return error.InvalidLabelType;

        const label_len: usize = length_byte; // 1..63
        if (pos + 1 + label_len > limit) return error.TruncatedName;
        labels += 1;
        if (labels > max_labels) return error.TooManyLabels;

        expanded_wire += 1 + label_len;
        if (expanded_wire + 1 > max_name_wire_len) return error.NameTooLong;

        if (out_len + label_len + 1 > max_name_text_len) return error.NameTooLong;
        var i: usize = 0;
        while (i < label_len) : (i += 1) {
            const ch = message[pos + 1 + i];
            if (ch == 0 or ch == '.') return error.InvalidNameByte;
            out.bytes[out_len] = if (options.preserve_case) ch else asciiLower(ch);
            out_len += 1;
        }
        out.bytes[out_len] = '.';
        out_len += 1;

        if (!jumped) consumed += 1 + label_len;
        pos += 1 + label_len;
    }

    if (out_len == 0 or out_len > max_name_text_len) return error.NameTooLong;
    out.len = out_len;
    return .{ .name = out, .consumed = consumed, .compressed = jumped };
}

/// `message` ends at RDLENGTH, but begins at the DNS header so backward
/// references still resolve against the original packet.
fn parseRdataName(message: []const u8, start: usize) DecodeError!Name {
    if (start >= message.len) return error.InvalidRdataLength;
    const decoded = try decodeNameAt(message, start, .{});
    if (decoded.consumed != message.len - start) return error.InvalidRdataLength;
    return decoded.name;
}

const ParsedSoa = struct {
    value: Soa,
    compressed: bool,
};

fn parseSoa(message: []const u8, start: usize, allow_compression: bool) DecodeError!ParsedSoa {
    const options = NameDecodeOptions{ .allow_compression = allow_compression };
    const mname = try decodeNameAt(message, start, options);
    const rname = try decodeNameAt(message, start + mname.consumed, options);
    const timers = start + mname.consumed + rname.consumed;
    if (message.len - timers != 20) return error.InvalidRdataLength;
    return .{
        .compressed = mname.compressed or rname.compressed,
        .value = .{
            .mname = mname.name,
            .rname = rname.name,
            .serial = readU32(message, timers),
            .refresh = readU32(message, timers + 4),
            .retry = readU32(message, timers + 8),
            .expire = readU32(message, timers + 12),
            .minimum = readU32(message, timers + 16),
        },
    };
}

/// These known RDATA layouts prohibit compressed names. Leave signature,
/// bitmap and unknown-type octets opaque, even when they look like pointers.
fn validateOpaqueRdata(rtype: u16, raw: []const u8) DecodeError!void {
    const start: usize = switch (rtype) {
        type_dname, type_nsec => 0,
        type_rrsig => 18,
        type_kx, type_svcb => 2, // RFC 2230 §3.1 explicitly forbids KX compression.
        type_soa => {
            _ = try parseSoa(raw, 0, false);
            return;
        },
        else => return,
    };
    const name = try decodeNameAt(raw, start, .{ .allow_compression = false });
    const end = start + name.consumed;
    if ((rtype == type_dname or rtype == type_kx) and end != raw.len) return error.InvalidRdataLength;
    if (rtype == type_svcb and !tlvsValid(raw[end..])) return error.InvalidHttps;
}

fn parseRecord(message: []const u8, cursor: *usize, section: RecordSection, names: Allocator) DecodeError!ParsedRecord {
    const owner = try decodeNameAt(message, cursor.*, .{});
    var pos = cursor.* + owner.consumed;
    if (pos < cursor.* or message.len - pos < 10) return error.TruncatedMessage;

    const rtype = readU16(message, pos);
    const rclass = readU16(message, pos + 2);
    const ttl = readU32(message, pos + 4);
    const rdlen = readU16(message, pos + 8);
    pos += 10;
    const rd_end = pos + @as(usize, rdlen);
    if (rd_end < pos or rd_end > message.len) return error.TruncatedMessage;

    if (rtype == type_opt) {
        if (section != .additional) return error.MisplacedOpt;
        if (!owner.name.isRoot()) return error.InvalidEdns;
        if (!tlvsValid(message[pos..rd_end])) return error.InvalidEdns;
        cursor.* = rd_end;
        return .{ .opt = Edns{
            .udp_payload_size = rclass,
            .ext_rcode = @as(u8, @intCast((ttl >> 24) & 0xFF)),
            .version = @as(u8, @intCast((ttl >> 16) & 0xFF)),
            .flags = @as(u16, @intCast(ttl & 0xFFFF)),
            .options = message[pos..rd_end],
        } };
    }

    const bounded = message[0..rd_end];
    var data: RData = undefined;
    switch (rtype) {
        type_a => {
            if (rdlen != 4) return error.InvalidRdataLength;
            var value: [4]u8 = undefined;
            @memcpy(value[0..], message[pos..rd_end]);
            data = .{ .a = value };
        },
        type_aaaa => {
            if (rdlen != 16) return error.InvalidRdataLength;
            var value: [16]u8 = undefined;
            @memcpy(value[0..], message[pos..rd_end]);
            data = .{ .aaaa = value };
        },
        type_ns => data = .{ .ns = try parseRdataName(bounded, pos) },
        type_md, type_mf, type_mb, type_mg, type_mr => data = .{ .mail = try parseRdataName(bounded, pos) },
        type_minfo => {
            const first = try decodeNameAt(bounded, pos, .{});
            const second = try decodeNameAt(bounded, pos + first.consumed, .{});
            if (first.consumed + second.consumed != rdlen) return error.InvalidRdataLength;
            const value = try names.create(Minfo);
            value.* = .{ .rmailbx = first.name, .emailbx = second.name };
            data = .{ .minfo = value };
        },
        type_mx => {
            if (rdlen < 3) return error.InvalidRdataLength;
            data = .{ .mx = .{
                .preference = readU16(message, pos),
                .exchange = try parseRdataName(bounded, pos + 2),
            } };
        },
        type_soa => {
            const parsed = try parseSoa(bounded, pos, true);
            if (parsed.compressed) {
                const value = try names.create(Soa);
                value.* = parsed.value;
                data = .{ .soa = value };
            } else {
                // Existing raw SOA users can retain a validated, relocatable
                // slice. Never expose a packet-relative pointer in this form.
                data = .{ .unknown = message[pos..rd_end] };
            }
        },
        type_cname => {
            const target = try parseRdataName(bounded, pos);
            data = .{ .cname = target };
        },
        type_ptr => {
            const target = try parseRdataName(bounded, pos);
            data = .{ .ptr = target };
        },
        type_txt => {
            if (!txtRdataValid(message[pos..rd_end])) return error.InvalidTxt;
            data = .{ .txt = message[pos..rd_end] };
        },
        type_srv => {
            if (rd_end - pos < 7) return error.InvalidSrv;
            const priority = readU16(message, pos);
            const weight = readU16(message, pos + 2);
            const port = readU16(message, pos + 4);
            const target_start = pos + 6;
            const decoded = try decodeNameAt(bounded, target_start, .{ .allow_compression = false });
            if (decoded.consumed != rd_end - target_start) return error.InvalidSrv;
            data = .{ .srv = .{
                .priority = priority,
                .weight = weight,
                .port = port,
                .target = decoded.name,
            } };
        },
        type_https => {
            if (rd_end - pos < 3) return error.InvalidHttps;
            const priority = readU16(message, pos);
            const target_start = pos + 2;
            const decoded = try decodeNameAt(bounded, target_start, .{ .allow_compression = false });
            const params_start = target_start + decoded.consumed;
            if (!tlvsValid(message[params_start..rd_end])) return error.InvalidHttps;
            data = .{ .https = .{
                .priority = priority,
                .target = decoded.name,
                .params = message[params_start..rd_end],
            } };
        },
        else => {
            try validateOpaqueRdata(rtype, message[pos..rd_end]);
            data = .{ .unknown = message[pos..rd_end] };
        },
    }

    cursor.* = rd_end;
    return .{ .record = Record{
        .name = owner.name,
        .rtype = rtype,
        .class = rclass,
        .ttl = effectiveTtl(ttl),
        .data = data,
    } };
}

fn parseQuestion(message: []const u8, cursor: *usize) DecodeError!Question {
    const decoded = try decodeNameAt(message, cursor.*, .{ .preserve_case = true });
    const pos = cursor.* + decoded.consumed;
    if (message.len - pos < 4) return error.TruncatedMessage;
    cursor.* = pos + 4;
    return .{
        .name = decoded.name.canonicalized(),
        .original_name = decoded.name,
        .qtype = readU16(message, pos),
        .qclass = readU16(message, pos + 2),
    };
}

/// Capture the question of an encoded outgoing query without allocating or
/// retaining the send buffer. This is not a substitute for decodeQuery on ingress.
pub fn queryQuestion(message: []const u8) DecodeError!Question {
    if (message.len > max_message_len) return error.MessageTooLarge;
    if (message.len < header_len) return error.TruncatedHeader;
    if (readU16(message, 2) & flag_qr != 0) return error.NotAQuery;
    if (readU16(message, 4) != 1) return error.InvalidQuestionCount;
    var pos: usize = header_len;
    return parseQuestion(message, &pos);
}

/// Allocation-free dispatch preflight after peer and ID matching. This does
/// not validate the rest of the response; decode it before using any records.
pub fn matchesResponseQuestion(message: []const u8, expected: *const Question) bool {
    if (message.len < header_len or message.len > max_message_len or readU16(message, 4) != 1) return false;
    const header = Header{ .flags = readU16(message, 2) };
    if (!header.qr() or header.opcode() != 0) return false;
    var pos: usize = header_len;
    const question = parseQuestion(message, &pos) catch return false;
    return question.eql(expected);
}

/// Decode a complete DNS message of at most 65_535 octets.
///
/// V1 permits at most one question. Counts must exactly match the records on
/// the wire and no trailing bytes are accepted. On success the caller owns the
/// returned message and must call `deinit(allocator)`.
pub fn decodeMessage(allocator: Allocator, wire: []const u8) DecodeError!Message {
    if (wire.len > max_message_len) return error.MessageTooLarge;
    if (wire.len < header_len) return error.TruncatedHeader;

    var msg = Message{};
    msg.header.id = readU16(wire, 0);
    msg.header.flags = readU16(wire, 2);
    msg.header.qdcount = readU16(wire, 4);
    msg.header.ancount = readU16(wire, 6);
    msg.header.nscount = readU16(wire, 8);
    msg.header.arcount = readU16(wire, 10);

    if (msg.header.qdcount > max_questions) return error.MultipleQuestions;
    if (@as(usize, msg.header.ancount) > max_records_per_section or
        @as(usize, msg.header.nscount) > max_records_per_section or
        @as(usize, msg.header.arcount) > max_records_per_section)
    {
        return error.TooManyRecords;
    }

    const total_declared: usize = @as(usize, msg.header.qdcount) +
        @as(usize, msg.header.ancount) +
        @as(usize, msg.header.nscount) +
        @as(usize, msg.header.arcount);
    if (total_declared > max_total_records + max_questions) return error.TooManyRecords;

    var cursor: usize = header_len;
    if (msg.header.qdcount == 1) msg.question = try parseQuestion(wire, &cursor);

    const record_count: usize = @as(usize, msg.header.ancount) +
        @as(usize, msg.header.nscount) +
        @as(usize, msg.header.arcount);
    if (record_count > max_total_records) return error.TooManyRecords;
    if (record_count > (wire.len - cursor) / min_record_wire_len) return error.InvalidCounts;

    msg._owned = true;
    msg._owned_name_data = std.heap.ArenaAllocator.init(allocator);
    const names = msg._owned_name_data.allocator();
    errdefer msg.deinit(allocator);

    const backing = try allocator.dupe(u8, wire);
    msg._owned_backing = backing;

    if (msg.header.ancount != 0) {
        const storage = try allocator.alloc(Record, @as(usize, msg.header.ancount));
        msg._owned_answers = storage;
        var i: usize = 0;
        while (i < storage.len) : (i += 1) {
            const parsed = try parseRecord(backing, &cursor, .answer, names);
            switch (parsed) {
                .record => |record| storage[i] = record,
                .opt => return error.MisplacedOpt,
            }
        }
        msg.answers = storage;
    }

    if (msg.header.nscount != 0) {
        const storage = try allocator.alloc(Record, @as(usize, msg.header.nscount));
        msg._owned_authorities = storage;
        var i: usize = 0;
        while (i < storage.len) : (i += 1) {
            const parsed = try parseRecord(backing, &cursor, .authority, names);
            switch (parsed) {
                .record => |record| storage[i] = record,
                .opt => return error.MisplacedOpt,
            }
        }
        msg.authorities = storage;
    }

    if (msg.header.arcount != 0) {
        const storage = try allocator.alloc(Record, @as(usize, msg.header.arcount));
        msg._owned_additionals = storage;
        var record_count_actual: usize = 0;
        var i: usize = 0;
        while (i < storage.len) : (i += 1) {
            const parsed = try parseRecord(backing, &cursor, .additional, names);
            switch (parsed) {
                .record => |record| {
                    storage[record_count_actual] = record;
                    record_count_actual += 1;
                },
                .opt => |edns| {
                    if (msg.edns != null) return error.DuplicateOpt;
                    msg.edns = edns;
                },
            }
        }
        msg.additionals = storage[0..record_count_actual];
    }

    if (cursor != backing.len) return error.TrailingBytes;
    return msg;
}

/// Decode a client query: QR must be clear and exactly one question is needed.
pub fn decodeQuery(allocator: Allocator, wire: []const u8) DecodeError!Message {
    var msg = try decodeMessage(allocator, wire);
    errdefer msg.deinit(allocator);
    if (msg.header.qr()) return error.NotAQuery;
    if (msg.question == null) return error.InvalidQuestionCount;
    return msg;
}

/// Scan an encoded response once and record every RR TTL field offset in wire
/// order. Excludes OPT pseudo-records (which have no cacheable TTL). Callers
/// can then age cached responses in place without decoding or re-encoding.
pub fn collectTtlOffsets(message: []const u8, out: []u16) !usize {
    return (try collectResponseOffsets(message, out)).ttls.len;
}

pub const ResponseOffsets = struct {
    /// Ordinary TTL offsets, borrowing the caller's scratch space.
    ttls: []const u16,
    /// Offset of the OPT TYPE field, even when OPT is not the final RR.
    opt: ?usize,
};

/// Locate the fixed-width metadata that can be patched without moving RDATA.
pub fn collectResponseOffsets(message: []const u8, out: []u16) !ResponseOffsets {
    if (message.len < header_len) return error.TruncatedMessage;
    const qdcount = readU16(message, 4);
    const ancount = readU16(message, 6);
    const nscount = readU16(message, 8);
    const arcount = readU16(message, 10);
    if (@as(usize, qdcount) > max_questions) return error.TooManyRecords;
    if (@as(usize, ancount) > max_records_per_section or
        @as(usize, nscount) > max_records_per_section or
        @as(usize, arcount) > max_records_per_section) return error.TooManyRecords;
    const total = @as(usize, ancount) + @as(usize, nscount) + @as(usize, arcount);
    if (total > max_total_records) return error.TooManyRecords;

    var pos: usize = header_len;
    for (0..qdcount) |_| {
        pos = try skipEncodedName(message, pos);
        if (message.len - pos < 4) return error.TruncatedMessage;
        pos += 4;
    }
    var count: usize = 0;
    var opt: ?usize = null;
    for (0..total) |_| {
        pos = try skipEncodedName(message, pos);
        if (message.len - pos < 10) return error.TruncatedMessage;
        const rtype = readU16(message, pos);
        const rdlen: usize = readU16(message, pos + 8);
        const ttl_offset = pos + 4;
        if (rtype == type_opt) {
            opt = pos;
        } else {
            if (count >= out.len) return error.TooManyRecords;
            if (ttl_offset > std.math.maxInt(u16)) return error.MessageTooLarge;
            out[count] = @intCast(ttl_offset);
            count += 1;
        }
        pos += 10;
        if (rdlen > message.len - pos) return error.TruncatedMessage;
        pos += rdlen;
    }
    if (pos != message.len) return error.TrailingBytes;
    return .{ .ttls = out[0..count], .opt = opt };
}

fn skipEncodedName(message: []const u8, start: usize) !usize {
    if (start >= message.len) return error.TruncatedMessage;
    var pos = start;
    while (pos < message.len) {
        const length = message[pos];
        if (length == 0) return pos + 1;
        if (length & 0xc0 == 0xc0) {
            if (message.len - pos < 2) return error.TruncatedMessage;
            return pos + 2;
        }
        if (length & 0xc0 != 0) return error.InvalidMessage;
        const next = pos + 1 + length;
        if (next > message.len) return error.TruncatedMessage;
        pos = next;
    }
    return error.TruncatedMessage;
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

pub const EncodeOptions = struct {
    /// Enable deterministic backwards name compression where permitted.
    compress: bool = true,
    /// Optional output for ordinary RR TTL positions in wire order. Supply
    /// one slot per record (excluding OPT); use only on successful encoding.
    ttl_offsets: ?[]u16 = null,
};

const SliceWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn write(self: *SliceWriter, bytes: []const u8) EncodeError!void {
        if (bytes.len > self.buf.len - self.pos) return error.NoSpace;
        @memcpy(self.buf[self.pos .. self.pos + bytes.len], bytes);
        self.pos += bytes.len;
    }

    fn patchU16(self: *SliceWriter, offset: usize, value: u16) void {
        if (offset + 2 <= self.pos) {
            self.buf[offset] = @as(u8, @intCast((value >> 8) & 0xFF));
            self.buf[offset + 1] = @as(u8, @intCast(value & 0xFF));
        }
    }
};

const CountingWriter = struct {
    len: usize = 0,
    limit: usize,

    fn write(self: *CountingWriter, bytes: []const u8) EncodeError!void {
        if (bytes.len > self.limit - self.len) return error.MessageTooLarge;
        self.len += bytes.len;
    }

    fn patchU16(self: *CountingWriter, offset: usize, value: u16) void {
        _ = self;
        _ = offset;
        _ = value;
    }
};

const CompressionEntry = struct {
    key_bytes: [max_name_wire_len]u8 = undefined,
    key_len: usize = 0,
    offset: u16 = 0,
};

const CompressionMap = struct {
    entries: [max_compression_entries]CompressionEntry = undefined,
    count: usize = 0,

    fn find(self: *const CompressionMap, suffix: []const u8) ?u16 {
        if (suffix.len == 0 or suffix.len > max_name_text_len) return null;
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const entry = &self.entries[i];
            if (entry.key_len != suffix.len) continue;
            var same = true;
            var k: usize = 0;
            while (k < suffix.len) : (k += 1) {
                if (entry.key_bytes[k] != asciiLower(suffix[k])) {
                    same = false;
                    break;
                }
            }
            if (same) return entry.offset;
        }
        return null;
    }

    fn add(self: *CompressionMap, suffix: []const u8, offset: usize) void {
        if (self.count >= max_compression_entries) return;
        if (offset > 0x3FFF) return;
        if (suffix.len == 0 or suffix.len > max_name_text_len) return;
        if (self.find(suffix) != null) return;

        const entry = &self.entries[self.count];
        var i: usize = 0;
        while (i < suffix.len) : (i += 1) {
            entry.key_bytes[i] = asciiLower(suffix[i]);
        }
        entry.key_len = suffix.len;
        entry.offset = @as(u16, @intCast(offset));
        self.count += 1;
    }
};

fn Encoder(comptime WriterType: type) type {
    return struct {
        writer: *WriterType,
        options: EncodeOptions,
        written: usize = 0,
        compression: CompressionMap = .{},

        const Self = @This();

        fn writeBytes(self: *Self, bytes: []const u8) EncodeError!void {
            if (bytes.len > max_message_len - self.written) return error.MessageTooLarge;
            try self.writer.write(bytes);
            self.written += bytes.len;
        }

        fn writeU8(self: *Self, value: u8) EncodeError!void {
            const buf = [_]u8{value};
            try self.writeBytes(buf[0..]);
        }

        fn writeU16(self: *Self, value: u16) EncodeError!void {
            const buf = [_]u8{
                @as(u8, @intCast((value >> 8) & 0xFF)),
                @as(u8, @intCast(value & 0xFF)),
            };
            try self.writeBytes(buf[0..]);
        }

        fn writeU32(self: *Self, value: u32) EncodeError!void {
            const buf = [_]u8{
                @as(u8, @intCast((value >> 24) & 0xFF)),
                @as(u8, @intCast((value >> 16) & 0xFF)),
                @as(u8, @intCast((value >> 8) & 0xFF)),
                @as(u8, @intCast(value & 0xFF)),
            };
            try self.writeBytes(buf[0..]);
        }

        fn writeName(self: *Self, name: *const Name, allow_compression: bool) EncodeError!void {
            try name.validateForEncoding();
            if (name.isRoot()) {
                try self.writeU8(0);
                return;
            }

            const text = name.asSlice();
            var starts: [max_labels]usize = undefined;
            var labels: usize = 0;
            var i: usize = 0;
            while (i < text.len) {
                var j = i;
                while (j < text.len and text[j] != '.') : (j += 1) {}
                if (j == i) return error.EmptyLabel;
                if (j - i > max_label_len) return error.LabelTooLong;
                if (j >= text.len) return error.MissingTrailingDot;
                if (labels >= max_labels) return error.TooManyLabels;
                starts[labels] = i;
                labels += 1;
                i = j + 1;
            }
            if (labels == 0) return error.InvalidNameByte;

            const use_compression = self.options.compress and allow_compression;
            var match_label: usize = labels;
            if (use_compression) {
                var candidate: usize = 0;
                while (candidate < labels) : (candidate += 1) {
                    if (self.compression.find(text[starts[candidate]..]) != null) {
                        match_label = candidate;
                        break;
                    }
                }
            }

            var written_labels: usize = 0;
            while (written_labels < match_label) : (written_labels += 1) {
                const label_start = starts[written_labels];
                var label_end = label_start;
                while (label_end < text.len and text[label_end] != '.') : (label_end += 1) {}
                const offset = self.written;
                try self.writeU8(@as(u8, @intCast(label_end - label_start)));
                try self.writeBytes(text[label_start..label_end]);
                if (use_compression) self.compression.add(text[label_start..], offset);
            }

            if (match_label < labels) {
                const pointer_offset = self.compression.find(text[starts[match_label]..]) orelse
                    return error.InvalidNameByte;
                try self.writeU16(0xC000 | pointer_offset);
            } else {
                try self.writeU8(0);
            }
        }

        fn writeQuestion(self: *Self, question: *const Question) EncodeError!void {
            const name_to_write = if (question.original_name.len != 0)
                &question.original_name
            else
                &question.name;
            try self.writeName(name_to_write, true);
            try self.writeU16(question.qtype);
            try self.writeU16(question.qclass);
        }

        fn writeRdata(self: *Self, record: *const Record) EncodeError!void {
            switch (record.data) {
                .a => |value| {
                    if (record.rtype != type_a) return error.RecordTypeMismatch;
                    try self.writeBytes(value[0..]);
                },
                .aaaa => |value| {
                    if (record.rtype != type_aaaa) return error.RecordTypeMismatch;
                    try self.writeBytes(value[0..]);
                },
                .ns => |*target| {
                    if (record.rtype != type_ns) return error.RecordTypeMismatch;
                    try self.writeName(target, true);
                },
                .mail => |*target| {
                    switch (record.rtype) {
                        type_md, type_mf, type_mb, type_mg, type_mr => {},
                        else => return error.RecordTypeMismatch,
                    }
                    try self.writeName(target, true);
                },
                .minfo => |value| {
                    if (record.rtype != type_minfo) return error.RecordTypeMismatch;
                    try self.writeName(&value.rmailbx, true);
                    try self.writeName(&value.emailbx, true);
                },
                .mx => |*value| {
                    if (record.rtype != type_mx) return error.RecordTypeMismatch;
                    try self.writeU16(value.preference);
                    try self.writeName(&value.exchange, true);
                },
                .soa => |value| {
                    if (record.rtype != type_soa) return error.RecordTypeMismatch;
                    try self.writeName(&value.mname, true);
                    try self.writeName(&value.rname, true);
                    try self.writeU32(value.serial);
                    try self.writeU32(value.refresh);
                    try self.writeU32(value.retry);
                    try self.writeU32(value.expire);
                    try self.writeU32(value.minimum);
                },
                .cname => |value| {
                    if (record.rtype != type_cname) return error.RecordTypeMismatch;
                    const target = value;
                    try self.writeName(&target, true);
                },
                .ptr => |value| {
                    if (record.rtype != type_ptr) return error.RecordTypeMismatch;
                    const target = value;
                    try self.writeName(&target, true);
                },
                .txt => |raw| {
                    if (record.rtype != type_txt) return error.RecordTypeMismatch;
                    if (!txtRdataValid(raw)) return error.InvalidTxt;
                    try self.writeBytes(raw);
                },
                .srv => |value| {
                    if (record.rtype != type_srv) return error.RecordTypeMismatch;
                    const target = value.target;
                    try self.writeU16(value.priority);
                    try self.writeU16(value.weight);
                    try self.writeU16(value.port);
                    try self.writeName(&target, false);
                },
                .https => |value| {
                    if (record.rtype != type_https) return error.RecordTypeMismatch;
                    if (!tlvsValid(value.params)) return error.InvalidHttps;
                    const target = value.target;
                    try self.writeU16(value.priority);
                    try self.writeName(&target, false);
                    try self.writeBytes(value.params);
                },
                .unknown => |raw| {
                    switch (record.rtype) {
                        type_opt => return error.MisplacedOpt,
                        type_a,
                        type_ns,
                        type_md,
                        type_mf,
                        type_cname,
                        type_mb,
                        type_mg,
                        type_mr,
                        type_ptr,
                        type_minfo,
                        type_mx,
                        type_txt,
                        type_aaaa,
                        type_srv,
                        type_https,
                        => return error.RecordTypeMismatch,
                        else => {},
                    }
                    if (raw.len > 0xFFFF) return error.MessageTooLarge;
                    validateOpaqueRdata(record.rtype, raw) catch return error.InvalidRdataLength;
                    try self.writeBytes(raw);
                },
            }
        }

        fn writeRecord(self: *Self, record: *const Record) EncodeError!void {
            try self.writeName(&record.name, true);
            try self.writeU16(record.rtype);
            try self.writeU16(record.class);
            // Record the final compressed layout, not the input packet's
            // offsets. The sizing pass must not write caller storage.
            if (WriterType == SliceWriter) {
                if (self.options.ttl_offsets) |offsets| {
                    if (offsets.len == 0) return error.NoSpace;
                    offsets[0] = @intCast(self.written);
                    self.options.ttl_offsets = offsets[1..];
                }
            }
            try self.writeU32(effectiveTtl(record.ttl));

            const rdlen_offset = self.written;
            try self.writeU16(0);
            const rdata_start = self.written;
            try self.writeRdata(record);
            const rdata_len = self.written - rdata_start;
            if (rdata_len > 0xFFFF) return error.MessageTooLarge;
            self.writer.patchU16(rdlen_offset, @as(u16, @intCast(rdata_len)));
        }

        fn writeEdns(self: *Self, edns: *const Edns) EncodeError!void {
            if (!edns.optionsValid()) {
                if (edns.options.len > 0xFFFF) return error.MessageTooLarge;
                return error.InvalidEdns;
            }
            try self.writeU8(0); // OPT owner name is root
            try self.writeU16(type_opt);
            try self.writeU16(edns.udp_payload_size);
            const ttl = (@as(u32, edns.ext_rcode) << 24) |
                (@as(u32, edns.version) << 16) |
                @as(u32, edns.flags);
            try self.writeU32(ttl);
            try self.writeU16(@as(u16, @intCast(edns.options.len)));
            try self.writeBytes(edns.options);
        }

        fn encodeMessage(self: *Self, msg: *const Message) EncodeError!void {
            const qcount: usize = if (msg.question != null) 1 else 0;
            const additional_count: usize = msg.additionals.len + (if (msg.edns != null) @as(usize, 1) else @as(usize, 0));
            if (msg.answers.len > max_records_per_section or
                msg.authorities.len > max_records_per_section or
                additional_count > max_records_per_section)
            {
                return error.TooManyRecords;
            }
            const total_records = msg.answers.len + msg.authorities.len + additional_count;
            if (total_records > max_total_records) return error.TooManyRecords;

            const qd: u16 = @intCast(qcount);
            const an: u16 = @intCast(msg.answers.len);
            const ns: u16 = @intCast(msg.authorities.len);
            const ar: u16 = @intCast(additional_count);
            const header_bytes = [_]u8{
                @as(u8, @intCast((msg.header.id >> 8) & 0xFF)),
                @as(u8, @intCast(msg.header.id & 0xFF)),
                @as(u8, @intCast((msg.header.flags >> 8) & 0xFF)),
                @as(u8, @intCast(msg.header.flags & 0xFF)),
                @as(u8, @intCast(qd >> 8)),
                @as(u8, @intCast(qd & 0xFF)),
                @as(u8, @intCast(an >> 8)),
                @as(u8, @intCast(an & 0xFF)),
                @as(u8, @intCast(ns >> 8)),
                @as(u8, @intCast(ns & 0xFF)),
                @as(u8, @intCast(ar >> 8)),
                @as(u8, @intCast(ar & 0xFF)),
            };
            try self.writeBytes(header_bytes[0..]);

            if (msg.question) |question_value| {
                const question = question_value;
                try self.writeQuestion(&question);
            }

            var i: usize = 0;
            while (i < msg.answers.len) : (i += 1) {
                try self.writeRecord(&msg.answers[i]);
            }
            i = 0;
            while (i < msg.authorities.len) : (i += 1) {
                try self.writeRecord(&msg.authorities[i]);
            }
            i = 0;
            while (i < msg.additionals.len) : (i += 1) {
                try self.writeRecord(&msg.additionals[i]);
            }
            if (msg.edns) |edns_value| {
                const edns = edns_value;
                try self.writeEdns(&edns);
            }
        }
    };
}

/// Encode into a caller-provided buffer with explicit options. Returns bytes written.
pub fn encodeMessageIntoOptions(msg: *const Message, out: []u8, options: EncodeOptions) EncodeError!usize {
    var slice_writer = SliceWriter{ .buf = out };
    var enc = Encoder(SliceWriter){ .writer = &slice_writer, .options = options };
    try enc.encodeMessage(msg);
    return enc.written;
}

pub fn encodeMessageInto(msg: *const Message, out: []u8) EncodeError!usize {
    return encodeMessageIntoOptions(msg, out, .{});
}

/// Encode into a new allocation of at most `max_len` bytes (never above 65_535).
pub fn encodeMessageAllocOptions(
    allocator: Allocator,
    msg: *const Message,
    max_len: usize,
    options: EncodeOptions,
) EncodeError![]u8 {
    const limit = @min(max_len, max_message_len);
    var counting = CountingWriter{ .limit = limit };
    const CountingEncoder = Encoder(CountingWriter);
    var count_enc = CountingEncoder{ .writer = &counting, .options = options };
    try count_enc.encodeMessage(msg);
    const len = count_enc.written;
    if (len == 0 or len > max_message_len) return error.MessageTooLarge;

    const buf = try allocator.alloc(u8, len);
    errdefer allocator.free(buf);
    var slice_writer = SliceWriter{ .buf = buf };
    const SliceEncoder = Encoder(SliceWriter);
    var enc = SliceEncoder{ .writer = &slice_writer, .options = options };
    try enc.encodeMessage(msg);
    if (enc.written != len) return error.MessageTooLarge;
    return buf;
}

pub fn encodeMessageAlloc(allocator: Allocator, msg: *const Message, max_len: usize) EncodeError![]u8 {
    return encodeMessageAllocOptions(allocator, msg, max_len, .{});
}

// ---------------------------------------------------------------------------
// UDP truncation and TCP retry decision
// ---------------------------------------------------------------------------

pub const UdpEncodeResult = struct {
    bytes: []u8,
    truncated: bool,
};

pub fn udpPayloadBudget(edns: ?Edns) u16 {
    const requested: u16 = if (edns) |value| value.udp_payload_size else default_udp_payload_size;
    return if (requested < min_udp_payload_size) min_udp_payload_size else requested;
}

pub fn isTruncatedFlags(flags: u16) bool {
    return (flags & flag_tc) != 0;
}

pub fn shouldRetryOverTcpFlags(flags: u16) bool {
    return isTruncatedFlags(flags);
}

pub fn shouldRetryOverTcp(msg: *const Message) bool {
    return msg.header.tc();
}

/// Encode a response for UDP. If the full message does not fit `max_payload`,
/// return a valid TC=1 response retaining the header/question/EDNS metadata and
/// no resource records. Never returns partially serialized bytes.
pub fn encodeUdpResponse(allocator: Allocator, msg: *const Message, max_payload: usize) UdpError!UdpEncodeResult {
    if (max_payload < header_len) return error.UdpBudgetTooSmall;
    const budget = @min(max_payload, max_message_len);

    const full = encodeMessageAlloc(allocator, msg, budget) catch |err| switch (err) {
        error.MessageTooLarge => {
            var edns_metadata: ?Edns = null;
            if (msg.edns) |edns| {
                edns_metadata = Edns{
                    .udp_payload_size = edns.udp_payload_size,
                    .ext_rcode = edns.ext_rcode,
                    .version = edns.version,
                    .flags = edns.flags,
                    .options = &.{},
                };
            }
            var truncated_msg = Message{
                .header = msg.header,
                .question = msg.question,
                .edns = edns_metadata,
            };
            truncated_msg.header.setTc(true);
            const bytes = encodeMessageAlloc(allocator, &truncated_msg, budget) catch |terr| switch (terr) {
                error.MessageTooLarge => return error.UdpBudgetTooSmall,
                else => return terr,
            };
            return .{ .bytes = bytes, .truncated = true };
        },
        else => return err,
    };
    return .{ .bytes = full, .truncated = msg.header.tc() };
}

// ---------------------------------------------------------------------------
// TCP framing
// ---------------------------------------------------------------------------

pub const TcpDecoderOptions = struct {
    max_frame_len: usize = max_message_len,
    stall_timeout_ms: u64 = default_tcp_stall_timeout_ms,
};

pub const TcpFeedResult = union(enum) {
    need_more,
    frame: []const u8,
};

pub fn tcpLengthFromPrefix(prefix: [2]u8) u16 {
    return (@as(u16, prefix[0]) << 8) | @as(u16, prefix[1]);
}

pub fn tcpLengthPrefix(length: u16) [2]u8 {
    return .{
        @as(u8, @intCast((length >> 8) & 0xFF)),
        @as(u8, @intCast(length & 0xFF)),
    };
}

/// Write one length-prefixed DNS/TCP frame. Validates everything before
/// modifying `out`; on error the output buffer is untouched.
pub fn writeTcpFrame(payload: []const u8, out: []u8) TcpError!usize {
    if (payload.len == 0) return error.EmptyFrame;
    if (payload.len > max_message_len) return error.FrameTooLarge;
    const total = tcp_length_prefix_len + payload.len;
    if (out.len < total) return error.OutputTooSmall;
    const prefix = tcpLengthPrefix(@as(u16, @intCast(payload.len)));
    out[0] = prefix[0];
    out[1] = prefix[1];
    @memcpy(out[tcp_length_prefix_len..total], payload);
    return total;
}

/// Incremental bounded TCP DNS frame decoder.
///
/// Supports split 2-byte prefixes, fragmented payloads and pipelined frames:
/// `feed` consumes bytes up to and including one complete frame and reports
/// `consumed` bytes used from the supplied chunk. The caller must process the
/// returned frame and call `release()` before feeding the remaining chunk.
/// Partial payloads are never returned. Stall checks use caller-supplied
/// monotonic milliseconds (for example CLOCK_BOOTTIME).
pub const TcpFrameDecoder = struct {
    allocator: Allocator,
    max_frame_len: usize,
    stall_timeout_ms: u64,
    prefix: [2]u8 = .{ 0, 0 },
    prefix_len: usize = 0,
    expected_len: usize = 0,
    payload: []u8 = &.{},
    payload_len: usize = 0,
    has_frame: bool = false,
    consumed: usize = 0,
    last_progress_ms: u64 = 0,

    pub fn init(allocator: Allocator, options: TcpDecoderOptions) TcpError!TcpFrameDecoder {
        if (options.max_frame_len == 0 or options.max_frame_len > max_message_len) {
            return error.InvalidFrameLimit;
        }
        if (options.stall_timeout_ms == 0) return error.InvalidTimeout;
        return .{
            .allocator = allocator,
            .max_frame_len = options.max_frame_len,
            .stall_timeout_ms = options.stall_timeout_ms,
        };
    }

    pub fn deinit(self: *TcpFrameDecoder) void {
        if (self.payload.len != 0) self.allocator.free(self.payload);
        self.payload = &.{};
        self.payload_len = 0;
        self.prefix = .{ 0, 0 };
        self.prefix_len = 0;
        self.expected_len = 0;
        self.has_frame = false;
        self.consumed = 0;
        self.last_progress_ms = 0;
    }

    fn active(self: *const TcpFrameDecoder) bool {
        return self.prefix_len != 0 or self.expected_len != 0 or self.payload_len != 0;
    }

    fn stalled(self: *const TcpFrameDecoder, now_ms: u64) bool {
        if (!self.active()) return false;
        if (now_ms < self.last_progress_ms) return true;
        return now_ms - self.last_progress_ms >= self.stall_timeout_ms;
    }

    fn resetActive(self: *TcpFrameDecoder) void {
        if (self.payload.len != 0) self.allocator.free(self.payload);
        self.payload = &.{};
        self.payload_len = 0;
        self.prefix = .{ 0, 0 };
        self.prefix_len = 0;
        self.expected_len = 0;
        self.has_frame = false;
        self.consumed = 0;
    }

    pub fn feed(self: *TcpFrameDecoder, chunk: []const u8, now_ms: u64) TcpError!TcpFeedResult {
        if (self.has_frame) return error.PreviousFrameNotConsumed;
        self.consumed = 0;
        if (self.active() and self.stalled(now_ms)) return error.StalledPeer;
        if (chunk.len == 0) return .need_more;

        var idx: usize = 0;
        while (idx < chunk.len) {
            if (self.prefix_len < tcp_length_prefix_len) {
                self.prefix[self.prefix_len] = chunk[idx];
                self.prefix_len += 1;
                idx += 1;
                self.last_progress_ms = now_ms;
                if (self.prefix_len == tcp_length_prefix_len) {
                    const expected = tcpLengthFromPrefix(self.prefix);
                    if (expected == 0) {
                        self.resetActive();
                        return error.EmptyFrame;
                    }
                    if (@as(usize, expected) > self.max_frame_len) {
                        self.resetActive();
                        return error.FrameTooLarge;
                    }
                    self.expected_len = @as(usize, expected);
                    self.payload = self.allocator.alloc(u8, self.expected_len) catch |err| {
                        self.resetActive();
                        return err;
                    };
                    self.payload_len = 0;
                }
                continue;
            }

            const remaining_payload = self.expected_len - self.payload_len;
            const remaining_chunk = chunk.len - idx;
            const take = @min(remaining_payload, remaining_chunk);
            @memcpy(self.payload[self.payload_len .. self.payload_len + take], chunk[idx .. idx + take]);
            self.payload_len += take;
            idx += take;
            self.last_progress_ms = now_ms;

            if (self.payload_len == self.expected_len) {
                self.has_frame = true;
                self.consumed = idx;
                return .{ .frame = self.payload[0..self.payload_len] };
            }
        }

        self.consumed = idx;
        return .need_more;
    }

    /// Release the current completed frame so the decoder can be reused.
    pub fn release(self: *TcpFrameDecoder) void {
        if (self.payload.len != 0) self.allocator.free(self.payload);
        self.payload = &.{};
        self.payload_len = 0;
        self.prefix = .{ 0, 0 };
        self.prefix_len = 0;
        self.expected_len = 0;
        self.has_frame = false;
        self.consumed = 0;
        self.last_progress_ms = 0;
    }

    /// Call on stream EOF. A partial prefix or payload is rejected.
    pub fn finish(self: *const TcpFrameDecoder) TcpError!void {
        if (self.has_frame) return error.PreviousFrameNotConsumed;
        if (self.active()) return error.TruncatedFrame;
    }
};
