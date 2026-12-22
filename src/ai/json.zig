//! Strict, bounded JSON parsing and writing for model output. Duplicate keys,
//! trailing data, excessive nesting and oversized input are rejected before any
//! model text is interpreted.

const std = @import("std");
const types = @import("types.zig");
const Error = types.Error;

pub const max_depth: usize = 8;
pub const max_rule_bytes: usize = 8 * 1024;

pub const Field = struct {
    key: []const u8,
    value: Value,
};

pub const Value = union(enum) {
    null,
    boolean: bool,
    number: []const u8,
    string: []const u8,
    array: []Value,
    object: []Field,
};

pub const Limits = struct {
    max_bytes: usize = max_rule_bytes,
    max_depth: usize = max_depth,
};

fn nextToken(scanner: *std.json.Scanner, allocator: std.mem.Allocator) Error!std.json.Token {
    return scanner.nextAlloc(allocator, .alloc_always) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
}

fn parseToken(
    scanner: *std.json.Scanner,
    allocator: std.mem.Allocator,
    depth: usize,
    token: std.json.Token,
    limits: Limits,
) Error!Value {
    if (depth > limits.max_depth) return error.NestingTooDeep;
    return switch (token) {
        .null => .null,
        .true => .{ .boolean = true },
        .false => .{ .boolean = false },
        .number => |raw| .{ .number = raw },
        .allocated_number => |raw| .{ .number = raw },
        .string => |text| .{ .string = text },
        .allocated_string => |text| .{ .string = text },
        .array_begin => blk: {
            if (depth + 1 > limits.max_depth) return error.NestingTooDeep;
            var items: std.ArrayListUnmanaged(Value) = .empty;
            while (true) {
                const next = nextToken(scanner, allocator) catch |err| return err;
                if (next == .array_end) break;
                try items.append(allocator, try parseToken(scanner, allocator, depth + 1, next, limits));
            }
            break :blk .{ .array = try items.toOwnedSlice(allocator) };
        },
        .object_begin => blk: {
            if (depth + 1 > limits.max_depth) return error.NestingTooDeep;
            var seen = std.StringHashMap(void).init(allocator);
            var fields: std.ArrayListUnmanaged(Field) = .empty;
            while (true) {
                const key_token = nextToken(scanner, allocator) catch |err| return err;
                if (key_token == .object_end) break;
                const key: []const u8 = switch (key_token) {
                    .string => |text| text,
                    .allocated_string => |text| text,
                    else => return error.InvalidJson,
                };
                const gop = seen.getOrPut(key) catch return error.OutOfMemory;
                if (gop.found_existing) return error.DuplicateField;
                const value_token = nextToken(scanner, allocator) catch |err| return err;
                const value = try parseToken(scanner, allocator, depth + 1, value_token, limits);
                try fields.append(allocator, .{ .key = key, .value = value });
            }
            break :blk .{ .object = try fields.toOwnedSlice(allocator) };
        },
        else => return error.InvalidJson,
    };
}

pub fn parseStrict(allocator: std.mem.Allocator, input: []const u8, limits: Limits) Error!Value {
    if (input.len > limits.max_bytes) return error.OversizedOutput;
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidJson;
    var scanner = std.json.Scanner.initCompleteInput(allocator, input);
    defer scanner.deinit();
    const first = nextToken(&scanner, allocator) catch |err| return err;
    const value = try parseToken(&scanner, allocator, 0, first, limits);
    const tail = nextToken(&scanner, allocator) catch |err| return err;
    if (tail != .end_of_document) return error.TrailingData;
    return value;
}

pub fn findField(fields: []const Field, key: []const u8) ?Value {
    for (fields) |field| {
        if (std.mem.eql(u8, field.key, key)) return field.value;
    }
    return null;
}

pub fn requireField(fields: []const Field, key: []const u8) Error!Value {
    return findField(fields, key) orelse return error.MissingField;
}

pub fn rejectUnknownFields(fields: []const Field, allowed: []const []const u8) Error!void {
    for (fields) |field| {
        var known = false;
        for (allowed) |name| {
            if (std.mem.eql(u8, field.key, name)) {
                known = true;
                break;
            }
        }
        if (!known) return error.InvalidModelOutput;
    }
}

pub fn expectObject(value: Value) Error![]const Field {
    return switch (value) {
        .object => |fields| fields,
        else => error.WrongType,
    };
}

pub fn expectArray(value: Value) Error![]const Value {
    return switch (value) {
        .array => |items| items,
        else => error.WrongType,
    };
}

pub fn expectString(value: Value, max_len: usize) Error![]const u8 {
    return switch (value) {
        .string => |text| {
            if (text.len == 0 or text.len > max_len) return error.InvalidModelOutput;
            return text;
        },
        else => error.WrongType,
    };
}

pub fn expectInteger(value: Value) Error!i64 {
    return switch (value) {
        .number => |raw| parseStrictInteger(raw) orelse return error.WrongType,
        else => error.WrongType,
    };
}

pub fn expectBool(value: Value) Error!bool {
    return switch (value) {
        .boolean => |flag| flag,
        else => error.WrongType,
    };
}

pub fn parseStrictInteger(raw: []const u8) ?i64 {
    if (raw.len == 0 or raw.len > 19) return null;
    var index: usize = 0;
    if (raw[0] == '-') {
        if (raw.len == 1) return null;
        index = 1;
    }
    if (raw.len > index and raw[index] == '0' and raw.len - 1 > index) return null;
    while (index < raw.len) : (index += 1) {
        if (raw[index] < '0' or raw[index] > '9') return null;
    }
    return std.fmt.parseInt(i64, raw, 10) catch null;
}

/// Conservative rejection of URLs, scheme-like values, scripts and shell
/// syntax before a value reaches the rule validator or an approval queue.
pub fn containsForbiddenDirective(text: []const u8) bool {
    if (std.mem.find(u8, text, "://") != null) return true;
    if (std.mem.find(u8, text, "<script") != null or
        std.mem.find(u8, text, "</script") != null or
        std.mem.find(u8, text, "```") != null or
        std.mem.find(u8, text, "${") != null or
        std.mem.find(u8, text, "$(") != null)
    {
        return true;
    }
    const prefixes = [_][]const u8{
        "javascript:", "vbscript:", "data:", "file:", "blob:", "about:",
    };
    for (prefixes) |prefix| {
        if (hasPrefixIgnoreCase(text, prefix)) return true;
    }
    for (text) |ch| {
        if (ch == 0x60) return true; // backtick
        if (ch == ' ' or ch == 0x0a or ch == 0x0d or ch == 0x09 or ch == 0x7f) return true;
    }
    return false;
}

fn hasPrefixIgnoreCase(text: []const u8, prefix: []const u8) bool {
    if (text.len < prefix.len) return false;
    for (text[0..prefix.len], prefix) |actual, expected| {
        if (std.ascii.toLower(actual) != std.ascii.toLower(expected)) return false;
    }
    return true;
}

pub const QuoteMode = enum {
    json,
    /// Escapes angle brackets and ampersands so untrusted names, values and
    /// metadata cannot close a prompt delimiter.
    untrusted,
};

pub fn writeQuoted(writer: *std.Io.Writer, text: []const u8, mode: QuoteMode) Error!void {
    try writeRaw(writer, "\"");
    for (text) |ch| {
        switch (ch) {
            '"' => try writeRaw(writer, "\\\""),
            '\\' => try writeRaw(writer, "\\\\"),
            0x00...0x1f => |byte| {
                switch (byte) {
                    '\n' => try writeRaw(writer, "\\n"),
                    '\r' => try writeRaw(writer, "\\r"),
                    '\t' => try writeRaw(writer, "\\t"),
                    else => writer.print("\\u{x:0>4}", .{byte}) catch return error.OutOfMemory,
                }
            },
            '<' => {
                if (mode == .untrusted) try writeRaw(writer, "\\u003c") else try writeRaw(writer, "<");
            },
            '>' => {
                if (mode == .untrusted) try writeRaw(writer, "\\u003e") else try writeRaw(writer, ">");
            },
            '&' => {
                if (mode == .untrusted) try writeRaw(writer, "\\u0026") else try writeRaw(writer, "&");
            },
            else => writer.writeByte(ch) catch return error.OutOfMemory,
        }
    }
    try writeRaw(writer, "\"");
}

fn writeRaw(writer: *std.Io.Writer, bytes: []const u8) Error!void {
    writer.writeAll(bytes) catch return error.OutOfMemory;
}


pub fn writeValue(writer: *std.Io.Writer, value: Value, mode: QuoteMode) Error!void {
    try writeValueDepth(writer, value, mode, 0);
}

fn writeValueDepth(writer: *std.Io.Writer, value: Value, mode: QuoteMode, depth: usize) Error!void {
    if (depth > max_depth) return error.NestingTooDeep;
    switch (value) {
        .null => try writeRaw(writer, "null"),
        .boolean => |flag| try writeRaw(writer, if (flag) "true" else "false"),
        .number => |raw| {
            _ = parseStrictInteger(raw) orelse return error.WrongType;
            try writeRaw(writer, raw);
        },
        .string => |text| try writeQuoted(writer, text, mode),
        .array => |items| {
            try writeRaw(writer, "[");
            for (items, 0..) |item, index| {
                if (index != 0) try writeRaw(writer, ",");
                try writeValueDepth(writer, item, mode, depth + 1);
            }
            try writeRaw(writer, "]");
        },
        .object => |fields| {
            try writeRaw(writer, "{");
            for (fields, 0..) |field, index| {
                if (index != 0) try writeRaw(writer, ",");
                try writeQuoted(writer, field.key, .json);
                try writeRaw(writer, ":");
                try writeValueDepth(writer, field.value, mode, depth + 1);
            }
            try writeRaw(writer, "}");
        },
    }
}

test "strict JSON rejects trailing data duplicate keys and deep nesting" {
    const testing = std.testing;
    const alloc = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();

    const parsed = try parseStrict(arena.allocator(), "{\"a\":1,\"b\":[true,\"x\"]}", .{});
    try testing.expect(parsed == .object);
    const fields = try expectObject(parsed);
    try testing.expectEqual(@as(usize, 2), fields.len);
    try testing.expectError(error.InvalidJson, parseStrict(arena.allocator(), "{}{}", .{}));
    try testing.expectError(error.DuplicateField, parseStrict(arena.allocator(), "{\"a\":1,\"a\":2}", .{}));
    try testing.expectError(error.NestingTooDeep, parseStrict(arena.allocator(), "[[[[[[[[[[1]]]]]]]]]]", .{}));
    try testing.expectError(error.OversizedOutput, parseStrict(arena.allocator(), "0", .{ .max_bytes = 0 }));
}

test "strict integers reject fractional and exponent syntax" {
    const testing = std.testing;
    try testing.expect(parseStrictInteger("12") != null);
    try testing.expect(parseStrictInteger("-3") != null);
    try testing.expect(parseStrictInteger("1.0") == null);
    try testing.expect(parseStrictInteger("1e3") == null);
    try testing.expect(parseStrictInteger("+1") == null);
    try testing.expect(parseStrictInteger("01") == null);
    try testing.expect(containsForbiddenDirective("http://127.0.0.1/x"));
    try testing.expect(containsForbiddenDirective("javascript:alert(1)"));
    try testing.expect(containsForbiddenDirective("rm -rf /"));
    try testing.expect(!containsForbiddenDirective("heat"));
    try testing.expect(!containsForbiddenDirective("Europe/Warsaw"));
}
