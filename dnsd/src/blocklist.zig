//! Immutable, validated DNS blocklist snapshots.
//!
//! The module contains a deterministic compiler for plain-domain and hosts
//! files, a compact big-endian binary format with exact/subtree matching, and a
//! validated runtime snapshot manager. Pure parsing, validation and matching
//! stay separate from filesystem access.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const format_version: u16 = 1;
pub const header_size: usize = 96;
pub const digest_size: usize = 32;
pub const digest_algorithm_sha256: u16 = 1;
pub const magic: [8]u8 = .{ 'D', 'N', 'S', 'D', 'B', 'L', 'K', '\x00' };

pub const max_snapshot_bytes: usize = 64 * 1024 * 1024;
pub const max_entries: usize = 2_000_000;
pub const max_name_bytes: usize = 254;
pub const max_label_bytes: usize = 63;
pub const max_labels: usize = 127;

pub const default_max_input_bytes: usize = 16 * 1024 * 1024;
pub const default_max_line_bytes: usize = 1024;
pub const default_max_work: usize = 64 * 1024 * 1024;

const off_magic: usize = 0;
const off_version: usize = 8;
const off_header_size: usize = 10;
const off_flags: usize = 12;
const off_digest_algorithm: usize = 16;
const off_reserved: usize = 18;
const off_total_size: usize = 20;
const off_exact_count: usize = 24;
const off_exact_offsets: usize = 28;
const off_exact_offsets_len: usize = 32;
const off_exact_names: usize = 36;
const off_exact_names_len: usize = 40;
const off_subtree_count: usize = 44;
const off_subtree_offsets: usize = 48;
const off_subtree_offsets_len: usize = 52;
const off_subtree_names: usize = 56;
const off_subtree_names_len: usize = 60;
const off_digest: usize = 64;

const max_entries_u32: u32 = @intCast(max_entries);

fn readU16(bytes: []const u8, offset: usize) u16 {
    return (@as(u16, bytes[offset]) << 8) |
        @as(u16, bytes[offset + 1]);
}

fn readU32(bytes: []const u8, offset: usize) u32 {
    return (@as(u32, bytes[offset]) << 24) |
        (@as(u32, bytes[offset + 1]) << 16) |
        (@as(u32, bytes[offset + 2]) << 8) |
        @as(u32, bytes[offset + 3]);
}

fn writeU16(bytes: []u8, offset: usize, value: u16) void {
    bytes[offset] = @truncate(value >> 8);
    bytes[offset + 1] = @truncate(value);
}

fn writeU32(bytes: []u8, offset: usize, value: u32) void {
    bytes[offset] = @truncate(value >> 24);
    bytes[offset + 1] = @truncate(value >> 16);
    bytes[offset + 2] = @truncate(value >> 8);
    bytes[offset + 3] = @truncate(value);
}

fn clampU32(value: usize) u32 {
    return if (value > std.math.maxInt(u32)) std.math.maxInt(u32) else @intCast(value);
}

fn align4(value: u64) u64 {
    return (value + 3) & ~@as(u64, 3);
}

pub fn sha256(data: []const u8) [digest_size]u8 {
    var out: [digest_size]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &out, .{});
    return out;
}

pub fn sha256Hex(data: []const u8) [digest_size * 2]u8 {
    return std.fmt.bytesToHex(sha256(data), .lower);
}

fn computeDigest(bytes: []const u8) [digest_size]u8 {
    std.debug.assert(bytes.len >= header_size);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(bytes[0..off_digest]);
    const zero: [digest_size]u8 = @splat(0);
    hasher.update(zero[0..]);
    hasher.update(bytes[off_digest + digest_size .. header_size]);
    hasher.update(bytes[header_size..]);
    var out: [digest_size]u8 = undefined;
    hasher.final(&out);
    return out;
}

pub const Format = enum { plain, hosts };
pub const Mode = enum { exact, subtree };

pub const Match = struct {
    exact: bool = false,
    subtree: bool = false,

    pub fn blocked(self: Match) bool {
        return self.exact or self.subtree;
    }
};

pub const CompileOptions = struct {
    format: Format = .plain,
    default_mode: Mode = .subtree,
    max_input_bytes: usize = default_max_input_bytes,
    max_line_bytes: usize = default_max_line_bytes,
    max_entries: usize = max_entries,
    max_work: usize = default_max_work,
    max_name_bytes: usize = max_name_bytes,
    max_label_bytes: usize = max_label_bytes,
    max_labels: usize = max_labels,
};

pub const DiagnosticCode = enum {
    input_too_large,
    line_too_long,
    work_limit,
    too_many_entries,
    empty_list,
    unsupported_pattern,
    invalid_domain,
    unsupported_hosts_address,
    missing_hosts_name,
    label_too_long,
    name_too_long,
    too_many_labels,
    output_too_large,
    internal_error,
};

pub const Diagnostic = struct {
    code: DiagnosticCode,
    line: u32 = 1,
    column: u32 = 1,
    text_buf: [256]u8 = undefined,
    text_len: u16 = 0,

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.text_buf[0..self.text_len];
    }

    fn init(code: DiagnosticCode, line: usize, column: usize, comptime format: []const u8, args: anytype) Diagnostic {
        var diag = Diagnostic{
            .code = code,
            .line = clampU32(line),
            .column = clampU32(column),
        };
        const text = std.fmt.bufPrint(diag.text_buf[0..], format, args) catch blk: {
            const fallback = "invalid input";
            @memcpy(diag.text_buf[0..fallback.len], fallback[0..]);
            break :blk diag.text_buf[0..fallback.len];
        };
        diag.text_len = @intCast(text.len);
        return diag;
    }
};

pub const ValidationError = error{
    Truncated,
    BadMagic,
    UnsupportedVersion,
    BadHeaderSize,
    BadFlags,
    BadDigestAlgorithm,
    NonZeroReserved,
    BadTotalSize,
    TrailingBytes,
    SnapshotTooLarge,
    EmptyList,
    TooManyEntries,
    CountOverflow,
    InvalidOffsetTable,
    InvalidOffset,
    UnalignedOffset,
    Overlap,
    InvalidName,
    NameTooLong,
    LabelTooLong,
    TooManyLabels,
    UnsortedNames,
    DuplicateName,
    InvalidDigest,
};

pub const Table = struct {
    count: u32,
    offsets_off: u32,
    names_off: u32,
    names_len: u32,
};

const Section = struct {
    offset: usize,
    len: usize,
};

fn sectionsOverlap(a: Section, b: Section) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start: u64 = @intCast(a.offset);
    const a_end: u64 = a_start + @as(u64, @intCast(a.len));
    const b_start: u64 = @intCast(b.offset);
    const b_end: u64 = b_start + @as(u64, @intCast(b.len));
    return a_start < b_end and b_start < a_end;
}

fn isCanonicalNameChar(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-';
}

fn validateCanonicalName(name: []const u8) ValidationError!void {
    if (name.len > max_name_bytes) return error.NameTooLong;
    if (name.len < 2 or name[name.len - 1] != '.') return error.InvalidName;

    const end_without_dot = name.len - 1;
    if (end_without_dot == 0) return error.InvalidName;

    var label_start: usize = 0;
    var label_len: usize = 0;
    var labels: usize = 0;
    var i: usize = 0;
    while (i < end_without_dot) : (i += 1) {
        const c = name[i];
        if (c == '.') {
            if (label_len == 0) return error.InvalidName;
            if (label_len > max_label_bytes) return error.LabelTooLong;
            if (name[label_start] == '-' or name[i - 1] == '-') return error.InvalidName;
            labels += 1;
            if (labels > max_labels) return error.TooManyLabels;
            label_start = i + 1;
            label_len = 0;
            continue;
        }
        if (!isCanonicalNameChar(c)) return error.InvalidName;
        label_len += 1;
        if (label_len > max_label_bytes) return error.LabelTooLong;
    }
    if (label_len == 0) return error.InvalidName;
    if (label_len > max_label_bytes) return error.LabelTooLong;
    if (name[label_start] == '-' or name[end_without_dot - 1] == '-') return error.InvalidName;
    labels += 1;
    if (labels > max_labels) return error.TooManyLabels;
}

fn validateTable(bytes: []const u8, table: Table) ValidationError!void {
    const count: usize = @intCast(table.count);
    const offsets_off: usize = @intCast(table.offsets_off);
    const names_off: usize = @intCast(table.names_off);
    const names_len: usize = @intCast(table.names_len);

    if (count == 0 and names_len != 0) return error.InvalidOffsetTable;

    const first_offset = readU32(bytes, offsets_off);
    if (first_offset != 0) return error.InvalidOffset;

    var previous_offset: usize = 0;
    var previous_name: []const u8 = &.{};
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const current_offset = readU32(bytes, offsets_off + i * 4);
        const next_offset = readU32(bytes, offsets_off + (i + 1) * 4);
        if (current_offset != previous_offset) return error.InvalidOffset;
        if (next_offset < current_offset) return error.InvalidOffset;
        if (next_offset > names_len) return error.InvalidOffset;

        const name_start = names_off + @as(usize, current_offset);
        const name_end = names_off + @as(usize, next_offset);
        const name = bytes[name_start..name_end];
        if (name.len == 0) return error.InvalidName;
        try validateCanonicalName(name);

        if (i > 0) {
            const order = std.mem.order(u8, previous_name, name);
            if (order == .eq) return error.DuplicateName;
            if (order == .gt) return error.UnsortedNames;
        }
        previous_name = name;
        previous_offset = @intCast(next_offset);
    }

    if (previous_offset != names_len) return error.InvalidOffset;
}

pub const View = struct {
    bytes: []const u8,
    exact: Table,
    subtree: Table,

    pub fn init(bytes: []const u8) ValidationError!View {
        if (bytes.len < header_size) return error.Truncated;
        if (bytes.len > max_snapshot_bytes) return error.SnapshotTooLarge;
        if (!std.mem.eql(u8, bytes[off_magic .. off_magic + magic.len], magic[0..])) return error.BadMagic;
        if (readU16(bytes, off_version) != format_version) return error.UnsupportedVersion;
        if (readU16(bytes, off_header_size) != header_size) return error.BadHeaderSize;
        if (readU32(bytes, off_flags) != 0) return error.BadFlags;
        if (readU16(bytes, off_digest_algorithm) != digest_algorithm_sha256) return error.BadDigestAlgorithm;
        if (readU16(bytes, off_reserved) != 0) return error.NonZeroReserved;

        const total_size_field = readU32(bytes, off_total_size);
        if (total_size_field < header_size) return error.BadTotalSize;
        const total_size: usize = @intCast(total_size_field);
        if (total_size > bytes.len) return error.Truncated;
        if (total_size < bytes.len) return error.TrailingBytes;

        var stored_digest: [digest_size]u8 = undefined;
        @memcpy(stored_digest[0..], bytes[off_digest .. off_digest + digest_size]);
        const computed_digest = computeDigest(bytes);
        if (!std.mem.eql(u8, stored_digest[0..], computed_digest[0..])) return error.InvalidDigest;

        const exact_count = readU32(bytes, off_exact_count);
        const exact_offsets_off = readU32(bytes, off_exact_offsets);
        const exact_offsets_len = readU32(bytes, off_exact_offsets_len);
        const exact_names_off = readU32(bytes, off_exact_names);
        const exact_names_len = readU32(bytes, off_exact_names_len);
        const subtree_count = readU32(bytes, off_subtree_count);
        const subtree_offsets_off = readU32(bytes, off_subtree_offsets);
        const subtree_offsets_len = readU32(bytes, off_subtree_offsets_len);
        const subtree_names_off = readU32(bytes, off_subtree_names);
        const subtree_names_len = readU32(bytes, off_subtree_names_len);

        if (exact_count > max_entries_u32 or subtree_count > max_entries_u32) return error.TooManyEntries;
        const total_count: u64 = @as(u64, exact_count) + @as(u64, subtree_count);
        if (total_count == 0) return error.EmptyList;
        if (total_count > @as(u64, max_entries)) return error.TooManyEntries;

        const expected_exact_offsets_len: u64 = (@as(u64, exact_count) + 1) * 4;
        const expected_subtree_offsets_len: u64 = (@as(u64, subtree_count) + 1) * 4;
        if (expected_exact_offsets_len > std.math.maxInt(u32) or expected_subtree_offsets_len > std.math.maxInt(u32)) {
            return error.CountOverflow;
        }
        if (@as(u64, exact_offsets_len) != expected_exact_offsets_len) return error.InvalidOffsetTable;
        if (@as(u64, subtree_offsets_len) != expected_subtree_offsets_len) return error.InvalidOffsetTable;

        const sections = [_]Section{
            .{ .offset = @intCast(exact_offsets_off), .len = @intCast(exact_offsets_len) },
            .{ .offset = @intCast(exact_names_off), .len = @intCast(exact_names_len) },
            .{ .offset = @intCast(subtree_offsets_off), .len = @intCast(subtree_offsets_len) },
            .{ .offset = @intCast(subtree_names_off), .len = @intCast(subtree_names_len) },
        };
        for (sections) |section| {
            if ((section.offset % 4) != 0) return error.UnalignedOffset;
            if (section.offset < header_size) return error.InvalidOffset;
            const end: u64 = @as(u64, section.offset) + @as(u64, section.len);
            if (end > @as(u64, total_size)) return error.InvalidOffset;
        }
        for (0..sections.len) |i| {
            for (i + 1..sections.len) |j| {
                if (sectionsOverlap(sections[i], sections[j])) return error.Overlap;
            }
        }

        const exact_table = Table{
            .count = exact_count,
            .offsets_off = exact_offsets_off,
            .names_off = exact_names_off,
            .names_len = exact_names_len,
        };
        const subtree_table = Table{
            .count = subtree_count,
            .offsets_off = subtree_offsets_off,
            .names_off = subtree_names_off,
            .names_len = subtree_names_len,
        };

        try validateTable(bytes, exact_table);
        try validateTable(bytes, subtree_table);

        return .{
            .bytes = bytes,
            .exact = exact_table,
            .subtree = subtree_table,
        };
    }

    pub fn exactCount(self: View) u32 {
        return self.exact.count;
    }

    pub fn subtreeCount(self: View) u32 {
        return self.subtree.count;
    }

    pub fn totalCount(self: View) u32 {
        return self.exact.count + self.subtree.count;
    }

    pub fn digest(self: View) [digest_size]u8 {
        var out: [digest_size]u8 = undefined;
        @memcpy(out[0..], self.bytes[off_digest .. off_digest + digest_size]);
        return out;
    }

    fn tableName(self: View, table: Table, index: usize) []const u8 {
        const offsets_off: usize = @intCast(table.offsets_off);
        const names_off: usize = @intCast(table.names_off);
        const start = readU32(self.bytes, offsets_off + index * 4);
        const end = readU32(self.bytes, offsets_off + (index + 1) * 4);
        return self.bytes[names_off + @as(usize, start) .. names_off + @as(usize, end)];
    }

    fn findInTable(self: View, table: Table, name: []const u8) bool {
        var lo: usize = 0;
        var hi: usize = @intCast(table.count);
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const candidate = self.tableName(table, mid);
            switch (std.mem.order(u8, candidate, name)) {
                .eq => return true,
                .lt => lo = mid + 1,
                .gt => hi = mid,
            }
        }
        return false;
    }

    /// Match a canonical lowercase ASCII name with a trailing dot. Query names
    /// from the DNS wire and policy layers already use that representation.
    pub fn matchCanonical(self: View, canonical: []const u8) Match {
        if (canonical.len == 0 or canonical[canonical.len - 1] != '.') return .{};

        const exact_match = self.findInTable(self.exact, canonical);
        if (self.findInTable(self.subtree, canonical)) {
            return .{ .exact = exact_match, .subtree = true };
        }

        var pos: usize = 0;
        while (pos < canonical.len) {
            const dot = std.mem.indexOfScalarPos(u8, canonical, pos, '.') orelse break;
            pos = dot + 1;
            if (pos >= canonical.len) break;
            if (self.findInTable(self.subtree, canonical[pos..])) {
                return .{ .exact = exact_match, .subtree = true };
            }
        }
        return .{ .exact = exact_match, .subtree = false };
    }

    pub fn isBlocked(self: View, canonical: []const u8) bool {
        return self.matchCanonical(canonical).blocked();
    }

    pub fn exactEntryExists(self: View, canonical: []const u8) bool {
        return self.findInTable(self.exact, canonical);
    }
};

pub const Snapshot = struct {
    allocator: Allocator,
    bytes: []u8,
    view: View,

    pub fn deinit(self: *Snapshot) void {
        self.allocator.free(self.bytes);
        self.* = undefined;
    }

    pub fn data(self: *const Snapshot) []const u8 {
        return self.bytes;
    }

    pub fn viewPtr(self: *const Snapshot) *const View {
        return &self.view;
    }
};

pub fn loadFromBytes(allocator: Allocator, bytes: []const u8) !Snapshot {
    if (bytes.len > max_snapshot_bytes) return error.SnapshotTooLarge;
    const owned = try allocator.alloc(u8, bytes.len);
    errdefer allocator.free(owned);
    @memcpy(owned, bytes);
    const view = try View.init(owned);
    return .{ .allocator = allocator, .bytes = owned, .view = view };
}

pub fn loadFromFile(allocator: Allocator, io: std.Io, path: []const u8) !Snapshot {
    const owned = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_snapshot_bytes + 1)) catch |err| switch (err) {
        error.StreamTooLong => return error.SnapshotTooLarge,
        else => return err,
    };
    errdefer allocator.free(owned);
    const view = try View.init(owned);
    return .{ .allocator = allocator, .bytes = owned, .view = view };
}

const EffectiveOptions = struct {
    format: Format,
    default_mode: Mode,
    max_input_bytes: usize,
    max_line_bytes: usize,
    max_entries: usize,
    max_work: usize,
    max_name_bytes: usize,
    max_label_bytes: usize,
    max_labels: usize,
};

const Entry = struct {
    offset: u32,
    len: u16,
    mode: Mode,
};

fn entryName(blob: []const u8, entry: Entry) []const u8 {
    const start: usize = entry.offset;
    const end: usize = start + entry.len;
    return blob[start..end];
}

fn entryLessThan(blob: []const u8, lhs: Entry, rhs: Entry) bool {
    const lhs_name = entryName(blob, lhs);
    const rhs_name = entryName(blob, rhs);
    const order = std.mem.order(u8, lhs_name, rhs_name);
    if (order != .eq) return order == .lt;
    return @intFromEnum(lhs.mode) < @intFromEnum(rhs.mode);
}

const ParseError = error{ ParseFailed, OutOfMemory };

fn isNameChar(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-';
}

fn isUnsupportedPatternChar(c: u8) bool {
    return switch (c) {
        '*', '|', '/', '^', '$', '@', '?', '=', '!', '{', '}', '[', ']', '\\', ':' => true,
        else => false,
    };
}

fn isIpv4Literal(s: []const u8) bool {
    var dots: usize = 0;
    var digits: usize = 0;
    for (s) |c| {
        if (c == '.') {
            dots += 1;
            continue;
        }
        if (c < '0' or c > '9') return false;
        digits += 1;
    }
    return dots == 3 and digits > 0;
}

fn isAllowedSinkIp(token: []const u8) bool {
    return std.mem.eql(u8, token, "0.0.0.0") or
        std.mem.eql(u8, token, "127.0.0.1") or
        std.mem.eql(u8, token, "::") or
        std.mem.eql(u8, token, "::1");
}

fn columnFor(line: []const u8, token: []const u8) usize {
    return (@intFromPtr(token.ptr) - @intFromPtr(line.ptr)) + 1;
}

const TokenInfo = struct {
    mode: Mode,
    len: usize,
};

const Parser = struct {
    allocator: Allocator,
    source: []const u8,
    options: EffectiveOptions,
    name_blob: std.ArrayList(u8) = .empty,
    entries: std.ArrayList(Entry) = .empty,
    work: usize = 0,
    diag: ?Diagnostic = null,

    fn fail(self: *Parser, code: DiagnosticCode, line: usize, column: usize, comptime format: []const u8, args: anytype) ParseError {
        self.diag = Diagnostic.init(code, line, column, format, args);
        return error.ParseFailed;
    }

    fn charge(self: *Parser, amount: usize, line: usize, column: usize) ParseError!void {
        if (amount > self.options.max_work -| self.work) {
            return self.fail(.work_limit, line, column, "work limit of {d} exceeded", .{self.options.max_work});
        }
        self.work += amount;
    }

    fn parseToken(
        self: *Parser,
        raw: []const u8,
        line_no: usize,
        col: usize,
        default_mode: Mode,
        out: *[max_name_bytes]u8,
    ) ParseError!TokenInfo {
        var mode = default_mode;
        var domain = raw;
        if (raw.len >= 6 and std.ascii.eqlIgnoreCase(raw[0..6], "exact:")) {
            mode = .exact;
            domain = raw[6..];
        } else if (raw.len >= 8 and std.ascii.eqlIgnoreCase(raw[0..8], "subtree:")) {
            mode = .subtree;
            domain = raw[8..];
        }

        if (domain.len == 0) return self.fail(.invalid_domain, line_no, col, "empty domain name", .{});
        if (domain[0] == '.') {
            return self.fail(.unsupported_pattern, line_no, col, "leading-dot wildcard is not supported; use explicit 'subtree:name'", .{});
        }
        for (domain) |ch| {
            if (isUnsupportedPatternChar(ch)) {
                return self.fail(.unsupported_pattern, line_no, col, "unsupported pattern character '{c}'; use exact:name or subtree:name", .{ch});
            }
            if (ch >= 0x80) {
                return self.fail(.invalid_domain, line_no, col, "non-ASCII domain name; use an IDNA A-label", .{});
            }
        }

        const has_trailing_dot = domain[domain.len - 1] == '.';
        const end_without_dot = if (has_trailing_dot) domain.len - 1 else domain.len;
        if (end_without_dot == 0) return self.fail(.invalid_domain, line_no, col, "invalid domain name", .{});
        const normalized_len = if (has_trailing_dot) domain.len else domain.len + 1;
        if (normalized_len > self.options.max_name_bytes) {
            return self.fail(.name_too_long, line_no, col, "name is {d} bytes; limit is {d}", .{ normalized_len, self.options.max_name_bytes });
        }
        if (isIpv4Literal(domain[0..end_without_dot])) {
            return self.fail(.invalid_domain, line_no, col, "IP address literal is not a permitted blocklist name", .{});
        }

        var label_start: usize = 0;
        var label_len: usize = 0;
        var labels: usize = 0;
        var i: usize = 0;
        while (i < end_without_dot) : (i += 1) {
            const ch = domain[i];
            if (ch == '.') {
                if (label_len == 0) return self.fail(.invalid_domain, line_no, col, "empty label in domain name", .{});
                if (label_len > self.options.max_label_bytes) return self.fail(.label_too_long, line_no, col, "label exceeds {d} bytes", .{self.options.max_label_bytes});
                if (out[label_start] == '-' or out[i - 1] == '-') return self.fail(.invalid_domain, line_no, col, "label must not start or end with '-'", .{});
                labels += 1;
                if (labels > self.options.max_labels) return self.fail(.too_many_labels, line_no, col, "name exceeds {d} labels", .{self.options.max_labels});
                out[i] = '.';
                label_len = 0;
                label_start = i + 1;
                continue;
            }
            const lower = std.ascii.toLower(ch);
            if (!isNameChar(lower)) return self.fail(.invalid_domain, line_no, col, "invalid character '{c}' in hostname", .{ch});
            out[i] = lower;
            label_len += 1;
            if (label_len > self.options.max_label_bytes) return self.fail(.label_too_long, line_no, col, "label exceeds {d} bytes", .{self.options.max_label_bytes});
        }
        if (label_len == 0) return self.fail(.invalid_domain, line_no, col, "empty label in domain name", .{});
        if (label_len > self.options.max_label_bytes) return self.fail(.label_too_long, line_no, col, "label exceeds {d} bytes", .{self.options.max_label_bytes});
        if (out[label_start] == '-' or out[end_without_dot - 1] == '-') return self.fail(.invalid_domain, line_no, col, "label must not start or end with '-'", .{});
        labels += 1;
        if (labels > self.options.max_labels) return self.fail(.too_many_labels, line_no, col, "name exceeds {d} labels", .{self.options.max_labels});
        out[end_without_dot] = '.';
        return .{ .mode = mode, .len = end_without_dot + 1 };
    }

    fn addEntry(self: *Parser, raw: []const u8, line_no: usize, col: usize, default_mode: Mode) ParseError!void {
        if (self.entries.items.len >= self.options.max_entries) {
            return self.fail(.too_many_entries, line_no, col, "entry limit of {d} reached", .{self.options.max_entries});
        }
        var buf: [max_name_bytes]u8 = undefined;
        const info = try self.parseToken(raw, line_no, col, default_mode, &buf);
        try self.charge(raw.len + 1, line_no, col);
        const name = buf[0..info.len];
        if (self.name_blob.items.len > max_snapshot_bytes or name.len > max_snapshot_bytes - self.name_blob.items.len) {
            return self.fail(.output_too_large, line_no, col, "name storage exceeds snapshot limit", .{});
        }
        const offset = self.name_blob.items.len;
        if (offset > std.math.maxInt(u32)) {
            return self.fail(.output_too_large, line_no, col, "name offset exceeds format limit", .{});
        }
        try self.name_blob.appendSlice(self.allocator, name);
        try self.entries.append(self.allocator, .{
            .offset = @intCast(offset),
            .len = @intCast(name.len),
            .mode = info.mode,
        });
    }

    fn parseLine(self: *Parser, line: []const u8, line_no: usize) ParseError!void {
        if (line.len > self.options.max_line_bytes) {
            return self.fail(.line_too_long, line_no, 1, "line is {d} bytes; limit is {d}", .{ line.len, self.options.max_line_bytes });
        }

        var content = line;
        if (std.mem.indexOfAny(u8, line, "#;")) |comment_index| {
            content = line[0..comment_index];
        }
        content = std.mem.trim(u8, content, " \t\r");
        if (content.len == 0) return;

        var tokens = std.mem.tokenizeAny(u8, content, " \t");
        const first = tokens.next() orelse return;
        const first_col = columnFor(line, first);

        switch (self.options.format) {
            .plain => {
                if (tokens.next()) |second| {
                    return self.fail(.unsupported_pattern, line_no, columnFor(line, second), "expected one domain per line; use --format hosts for hosts entries", .{});
                }
                try self.addEntry(first, line_no, first_col, self.options.default_mode);
            },
            .hosts => {
                if (!isAllowedSinkIp(first)) {
                    return self.fail(.unsupported_hosts_address, line_no, first_col, "hosts entry must use sink IP 0.0.0.0, 127.0.0.1, ::, or ::1", .{});
                }
                var host_count: usize = 0;
                while (tokens.next()) |token| {
                    host_count += 1;
                    try self.addEntry(token, line_no, columnFor(line, token), self.options.default_mode);
                }
                if (host_count == 0) {
                    return self.fail(.missing_hosts_name, line_no, first_col, "hosts entry is missing a hostname", .{});
                }
            },
        }
    }

    fn parseSource(self: *Parser) ParseError!void {
        var pos: usize = 0;
        var line_no: usize = 1;
        while (pos <= self.source.len) {
            const newline = std.mem.indexOfScalarPos(u8, self.source, pos, '\n') orelse self.source.len;
            var line = self.source[pos..newline];
            if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
            if (line_no == 1 and line.len >= 3 and std.mem.eql(u8, line[0..3], "\xEF\xBB\xBF")) {
                line = line[3..];
            }
            try self.parseLine(line, line_no);
            if (newline == self.source.len) break;
            pos = newline + 1;
            line_no += 1;
        }
    }
};

pub const CompileResult = union(enum) {
    ok: Snapshot,
    err: Diagnostic,
};

pub fn compile(allocator: Allocator, source: []const u8, options: CompileOptions) !CompileResult {
    const effective = EffectiveOptions{
        .format = options.format,
        .default_mode = options.default_mode,
        .max_input_bytes = @min(options.max_input_bytes, default_max_input_bytes),
        .max_line_bytes = @min(options.max_line_bytes, default_max_line_bytes),
        .max_entries = @min(options.max_entries, max_entries),
        .max_work = @min(options.max_work, default_max_work),
        .max_name_bytes = @min(options.max_name_bytes, max_name_bytes),
        .max_label_bytes = @min(options.max_label_bytes, max_label_bytes),
        .max_labels = @min(options.max_labels, max_labels),
    };

    if (source.len > effective.max_input_bytes) {
        return .{ .err = Diagnostic.init(.input_too_large, 1, 1, "input is {d} bytes; limit is {d}", .{ source.len, effective.max_input_bytes }) };
    }
    if (source.len > effective.max_work) {
        return .{ .err = Diagnostic.init(.work_limit, 1, 1, "input work is {d} bytes; limit is {d}", .{ source.len, effective.max_work }) };
    }

    var parser = Parser{
        .allocator = allocator,
        .source = source,
        .options = effective,
    };
    defer parser.name_blob.deinit(allocator);
    defer parser.entries.deinit(allocator);

    parser.parseSource() catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseFailed => return .{ .err = parser.diag orelse Diagnostic.init(.internal_error, 1, 1, "parse failed", .{}) },
    };

    if (parser.entries.items.len == 0) {
        return .{ .err = Diagnostic.init(.empty_list, 1, 1, "no blocklist entries found", .{}) };
    }

    const blob = parser.name_blob.items;
    std.mem.sort(Entry, parser.entries.items, blob, entryLessThan);

    var exact_names: std.ArrayList(u8) = .empty;
    defer exact_names.deinit(allocator);
    var exact_offsets: std.ArrayList(u32) = .empty;
    defer exact_offsets.deinit(allocator);
    var subtree_names: std.ArrayList(u8) = .empty;
    defer subtree_names.deinit(allocator);
    var subtree_offsets: std.ArrayList(u32) = .empty;
    defer subtree_offsets.deinit(allocator);

    try exact_offsets.append(allocator, 0);
    try subtree_offsets.append(allocator, 0);

    var previous: ?Entry = null;
    for (parser.entries.items) |entry| {
        const name = entryName(blob, entry);
        if (previous) |prev| {
            if (prev.mode == entry.mode and std.mem.eql(u8, entryName(blob, prev), name)) continue;
        }
        previous = entry;
        switch (entry.mode) {
            .exact => {
                if (exact_names.items.len > max_snapshot_bytes or name.len > max_snapshot_bytes - exact_names.items.len) {
                    return .{ .err = Diagnostic.init(.output_too_large, 1, 1, "snapshot exceeds size limit", .{}) };
                }
                try exact_names.appendSlice(allocator, name);
                try exact_offsets.append(allocator, @intCast(exact_names.items.len));
            },
            .subtree => {
                if (subtree_names.items.len > max_snapshot_bytes or name.len > max_snapshot_bytes - subtree_names.items.len) {
                    return .{ .err = Diagnostic.init(.output_too_large, 1, 1, "snapshot exceeds size limit", .{}) };
                }
                try subtree_names.appendSlice(allocator, name);
                try subtree_offsets.append(allocator, @intCast(subtree_names.items.len));
            },
        }
    }

    const exact_count = exact_offsets.items.len - 1;
    const subtree_count = subtree_offsets.items.len - 1;
    if (exact_count + subtree_count > max_entries) {
        return .{ .err = Diagnostic.init(.too_many_entries, 1, 1, "snapshot exceeds entry limit", .{}) };
    }

    const exact_offsets_len: u64 = @as(u64, @intCast(exact_offsets.items.len)) * 4;
    const subtree_offsets_len: u64 = @as(u64, @intCast(subtree_offsets.items.len)) * 4;

    var pos: u64 = header_size;
    const exact_offsets_off: usize = @intCast(pos);
    pos += exact_offsets_len;
    if (pos > max_snapshot_bytes) return .{ .err = Diagnostic.init(.output_too_large, 1, 1, "snapshot exceeds size limit", .{}) };

    pos = align4(pos);
    const exact_names_off: usize = @intCast(pos);
    pos += @intCast(exact_names.items.len);
    if (pos > max_snapshot_bytes) return .{ .err = Diagnostic.init(.output_too_large, 1, 1, "snapshot exceeds size limit", .{}) };

    pos = align4(pos);
    const subtree_offsets_off: usize = @intCast(pos);
    pos += subtree_offsets_len;
    if (pos > max_snapshot_bytes) return .{ .err = Diagnostic.init(.output_too_large, 1, 1, "snapshot exceeds size limit", .{}) };

    pos = align4(pos);
    const subtree_names_off: usize = @intCast(pos);
    pos += @intCast(subtree_names.items.len);
    if (pos > max_snapshot_bytes or pos > std.math.maxInt(u32)) {
        return .{ .err = Diagnostic.init(.output_too_large, 1, 1, "snapshot exceeds size limit", .{}) };
    }

    const total_size: usize = @intCast(pos);
    const bytes = try allocator.alloc(u8, total_size);
    @memset(bytes, 0);

    @memcpy(bytes[off_magic .. off_magic + magic.len], magic[0..]);
    writeU16(bytes, off_version, format_version);
    writeU16(bytes, off_header_size, @intCast(header_size));
    writeU32(bytes, off_flags, 0);
    writeU16(bytes, off_digest_algorithm, digest_algorithm_sha256);
    writeU16(bytes, off_reserved, 0);
    writeU32(bytes, off_total_size, @intCast(total_size));
    writeU32(bytes, off_exact_count, @intCast(exact_count));
    writeU32(bytes, off_exact_offsets, @intCast(exact_offsets_off));
    writeU32(bytes, off_exact_offsets_len, @intCast(exact_offsets_len));
    writeU32(bytes, off_exact_names, @intCast(exact_names_off));
    writeU32(bytes, off_exact_names_len, @intCast(exact_names.items.len));
    writeU32(bytes, off_subtree_count, @intCast(subtree_count));
    writeU32(bytes, off_subtree_offsets, @intCast(subtree_offsets_off));
    writeU32(bytes, off_subtree_offsets_len, @intCast(subtree_offsets_len));
    writeU32(bytes, off_subtree_names, @intCast(subtree_names_off));
    writeU32(bytes, off_subtree_names_len, @intCast(subtree_names.items.len));

    for (exact_offsets.items, 0..) |value, i| {
        writeU32(bytes, exact_offsets_off + i * 4, value);
    }
    if (exact_names.items.len > 0) {
        @memcpy(bytes[exact_names_off .. exact_names_off + exact_names.items.len], exact_names.items);
    }
    for (subtree_offsets.items, 0..) |value, i| {
        writeU32(bytes, subtree_offsets_off + i * 4, value);
    }
    if (subtree_names.items.len > 0) {
        @memcpy(bytes[subtree_names_off .. subtree_names_off + subtree_names.items.len], subtree_names.items);
    }

    const digest = computeDigest(bytes);
    @memcpy(bytes[off_digest .. off_digest + digest_size], digest[0..]);

    const view = View.init(bytes) catch {
        allocator.free(bytes);
        return .{ .err = Diagnostic.init(.internal_error, 1, 1, "internal snapshot validation failed", .{}) };
    };

    return .{ .ok = .{
        .allocator = allocator,
        .bytes = bytes,
        .view = view,
    } };
}

pub const EmbeddedMeta = struct {
    name: []const u8,
    version: []const u8,
    provenance: []const u8,
    license: []const u8,
    source_sha256: [digest_size]u8,
    is_test_fixture: bool = false,
};

pub const EmbeddedAsset = struct {
    bytes: []const u8,
    meta: EmbeddedMeta,

    pub fn validate(self: EmbeddedAsset) ValidationError!View {
        return View.init(self.bytes);
    }
};

pub fn assertEmbeddedMeta(comptime meta: EmbeddedMeta) void {
    if (meta.name.len == 0) @compileError("embedded blocklist metadata requires a name");
    if (meta.version.len == 0) @compileError("embedded blocklist metadata requires a version");
    if (meta.provenance.len == 0) @compileError("embedded blocklist metadata requires provenance");
    if (meta.license.len == 0) @compileError("embedded blocklist metadata requires a license");
}

pub fn embedded(comptime bytes: []const u8, comptime meta: EmbeddedMeta) EmbeddedAsset {
    comptime {
        assertEmbeddedMeta(meta);
        if (bytes.len < header_size) @compileError("embedded blocklist snapshot is truncated");
        if (bytes.len > max_snapshot_bytes) @compileError("embedded blocklist snapshot is too large");
        if (!std.mem.eql(u8, bytes[off_magic .. off_magic + magic.len], magic[0..])) @compileError("embedded blocklist snapshot has invalid magic");
        if (readU16(bytes, off_version) != format_version) @compileError("embedded blocklist snapshot has unsupported version");
        if (readU16(bytes, off_header_size) != header_size) @compileError("embedded blocklist snapshot has unsupported header size");
        if (@as(usize, readU32(bytes, off_total_size)) != bytes.len) @compileError("embedded blocklist snapshot length mismatch");
    }
    return .{ .bytes = bytes, .meta = meta };
}

pub const ManagedSnapshot = struct {
    bytes: []const u8,
    owned: ?[]u8,
    view: View,
    refs: std.atomic.Value(usize) = .init(1),

    fn destroy(self: *ManagedSnapshot, allocator: Allocator) void {
        if (self.owned) |owned_bytes| allocator.free(owned_bytes);
        allocator.destroy(self);
    }
};

pub const RejectReason = enum {
    invalid_snapshot,
    empty_replacement,
    snapshot_too_large,
    out_of_memory,
    io_failed,
};

pub const Status = struct {
    has_snapshot: bool,
    active_is_fallback: bool,
    degraded: bool,
    generation: u64,
    exact_count: u32,
    subtree_count: u32,
    last_reject: ?RejectReason,
};

pub const InstallOutcome = union(enum) {
    installed: Status,
    rejected: struct {
        reason: RejectReason,
        status: Status,
    },
};

pub const Reader = struct {
    manager: *Manager,
    snapshot: ?*ManagedSnapshot,

    pub fn view(self: *const Reader) ?*const View {
        if (self.snapshot) |snap| return &snap.view;
        return null;
    }

    pub fn deinit(self: *Reader) void {
        if (self.snapshot) |snap| {
            self.manager.releaseSnapshot(snap);
            self.snapshot = null;
        }
    }
};

pub const Manager = struct {
    allocator: Allocator,
    gate: std.atomic.Value(bool) = .init(false),
    current: ?*ManagedSnapshot = null,
    fallback: ?*ManagedSnapshot = null,
    generation: u64 = 0,
    degraded: bool = true,
    last_reject: ?RejectReason = null,

    pub fn init(allocator: Allocator, embedded_asset: ?EmbeddedAsset) !Manager {
        if (embedded_asset) |asset| {
            const view = try View.init(asset.bytes);
            const snap = try allocator.create(ManagedSnapshot);
            snap.* = .{
                .bytes = asset.bytes,
                .owned = null,
                .view = view,
                .refs = .init(1),
            };
            _ = snap.refs.fetchAdd(1, .monotonic);
            return .{
                .allocator = allocator,
                .current = snap,
                .fallback = snap,
                .degraded = false,
            };
        }
        return .{ .allocator = allocator, .degraded = true };
    }

    pub fn initWithFallbackCopy(allocator: Allocator, bytes: []const u8) !Manager {
        if (bytes.len > max_snapshot_bytes) return error.SnapshotTooLarge;
        const owned = try allocator.dupe(u8, bytes);
        errdefer allocator.free(owned);
        const view = try View.init(owned);
        const snap = try allocator.create(ManagedSnapshot);
        snap.* = .{
            .bytes = owned,
            .owned = owned,
            .view = view,
            .refs = .init(1),
        };
        _ = snap.refs.fetchAdd(1, .monotonic);
        return .{
            .allocator = allocator,
            .current = snap,
            .fallback = snap,
            .degraded = false,
        };
    }

    pub fn deinit(self: *Manager) void {
        if (self.current) |snap| self.releaseSnapshot(snap);
        if (self.fallback) |snap| self.releaseSnapshot(snap);
        self.* = undefined;
    }

    fn gateLock(self: *Manager) void {
        while (self.gate.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn gateUnlock(self: *Manager) void {
        self.gate.store(false, .release);
    }

    fn releaseSnapshot(self: *Manager, snap: *ManagedSnapshot) void {
        if (snap.refs.fetchSub(1, .acq_rel) == 1) {
            snap.destroy(self.allocator);
        }
    }

    pub fn acquire(self: *Manager) ?Reader {
        self.gateLock();
        defer self.gateUnlock();
        const snap = self.current orelse return null;
        _ = snap.refs.fetchAdd(1, .monotonic);
        return .{ .manager = self, .snapshot = snap };
    }

    fn statusLocked(self: *const Manager) Status {
        const current = self.current;
        return .{
            .has_snapshot = current != null,
            .active_is_fallback = current != null and self.fallback != null and current == self.fallback,
            .degraded = self.degraded,
            .generation = self.generation,
            .exact_count = if (current) |snap| snap.view.exactCount() else 0,
            .subtree_count = if (current) |snap| snap.view.subtreeCount() else 0,
            .last_reject = self.last_reject,
        };
    }

    pub fn status(self: *Manager) Status {
        self.gateLock();
        defer self.gateUnlock();
        return self.statusLocked();
    }

    fn reject(self: *Manager, reason: RejectReason) InstallOutcome {
        self.gateLock();
        self.degraded = true;
        self.last_reject = reason;
        const current_status = self.statusLocked();
        self.gateUnlock();
        return .{ .rejected = .{ .reason = reason, .status = current_status } };
    }

    fn installOwned(self: *Manager, owned: []u8) InstallOutcome {
        const view = View.init(owned) catch |err| {
            self.allocator.free(owned);
            return self.reject(switch (err) {
                error.EmptyList => .empty_replacement,
                error.SnapshotTooLarge => .snapshot_too_large,
                else => .invalid_snapshot,
            });
        };
        const snap = self.allocator.create(ManagedSnapshot) catch {
            self.allocator.free(owned);
            return self.reject(.out_of_memory);
        };
        snap.* = .{
            .bytes = owned,
            .owned = owned,
            .view = view,
            .refs = .init(1),
        };

        self.gateLock();
        const old = self.current;
        self.current = snap;
        self.generation +%= 1;
        self.degraded = false;
        self.last_reject = null;
        self.gateUnlock();

        if (old) |old_snap| self.releaseSnapshot(old_snap);
        const current_status = self.status();
        return .{ .installed = current_status };
    }

    pub fn install(self: *Manager, bytes: []const u8) InstallOutcome {
        if (bytes.len > max_snapshot_bytes) return self.reject(.snapshot_too_large);
        const owned = self.allocator.alloc(u8, bytes.len) catch return self.reject(.out_of_memory);
        @memcpy(owned, bytes);
        return self.installOwned(owned);
    }

    pub fn installFile(self: *Manager, io: std.Io, path: []const u8) InstallOutcome {
        const data = std.Io.Dir.cwd().readFileAlloc(io, path, self.allocator, .limited(max_snapshot_bytes + 1)) catch |err| switch (err) {
            error.OutOfMemory => return self.reject(.out_of_memory),
            error.StreamTooLong => return self.reject(.snapshot_too_large),
            else => return self.reject(.io_failed),
        };
        return self.installOwned(data);
    }
};
