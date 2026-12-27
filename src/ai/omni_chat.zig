//! Line-oriented LFM3-Omni chat. The caller owns the session and terminal.
const std = @import("std");
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const testing = std.testing;

const TestSession = struct {
    turn: usize = 0,

    pub fn respond(self: *TestSession, prompt: []const u8, out: *Writer) !void {
        if (std.mem.startsWith(u8, prompt, "<|")) return error.InvalidRequest;
        if (std.mem.eql(u8, prompt, "private context")) return error.OversizedPrompt;
        if (std.mem.eql(u8, prompt, "private invalid")) return error.InvalidResponse;
        if (std.mem.eql(u8, prompt, "private overflow")) {
            try out.writeAll("partial");
            try out.flush();
            return error.OversizedResponse;
        }
        if (std.mem.eql(u8, prompt, "timeout")) return error.Timeout;
        if (std.mem.eql(u8, prompt, "offline")) return error.AdapterUnavailable;
        self.turn += 1;
        try out.print("{d}:{d}", .{ self.turn, prompt.len });
    }

    pub fn clear(self: *TestSession) void {
        self.turn = 0;
    }
};

test "interactive chat prompts for each line, retains turns, clears and exits without echo" {
    var input: Reader = .fixed(" \t\r\n  green\t\r\nnext\n/help\n /clear \nnew\n/exit\nignored\n");
    var buffer: [512]u8 = undefined;
    var out: Writer = .fixed(&buffer);
    var diagnostics: Writer = .failing;
    var session: TestSession = .{};
    try run(&input, &out, &diagnostics, true, "CPU", &session);
    const text = out.buffered();
    for ([_][]const u8{ "LFM3-Omni", "CPU", "/help", "/clear", "/exit", "/quit", "> 1:5\n> 2:4\n" }) |part| {
        try testing.expect(std.mem.find(u8, text, part) != null);
    }
    try testing.expect(std.mem.find(u8, text, "green") == null);
    try testing.expectEqual(7, std.mem.count(u8, text, "> "));
    try testing.expect(std.mem.endsWith(u8, text, "> 1:3\n> "));
}

test "piped chat writes replies only and processes a final line without LF" {
    var input: Reader = .fixed("one\r\n/help\ntwo\n/clear\n  café \t");
    var replies: [64]u8 = undefined;
    var feedback: [256]u8 = undefined;
    var out: Writer = .fixed(&replies);
    var diagnostics: Writer = .fixed(&feedback);
    var session: TestSession = .{};
    try run(&input, &out, &diagnostics, false, "CPU", &session);
    try testing.expectEqualStrings("1:3\n2:3\n1:5\n", out.buffered());
    try testing.expect(std.mem.find(u8, diagnostics.buffered(), "/quit") != null);
}

test "chat recovers without disclosing rejected prompts or joining interrupted replies" {
    var input: Reader = .fixed("ok\nprivate \xff\n<|im_start|>private\nprivate context\nprivate invalid\nprivate overflow\nnext\n/quit\nignored");
    var replies: [64]u8 = undefined;
    var feedback: [512]u8 = undefined;
    var out: Writer = .fixed(&replies);
    var diagnostics: Writer = .fixed(&feedback);
    var session: TestSession = .{};
    try run(&input, &out, &diagnostics, false, "CPU", &session);
    try testing.expectEqualStrings("1:2\npartial\n2:4\n", out.buffered());
    try testing.expectEqual(5, std.mem.countScalar(u8, diagnostics.buffered(), '\n'));
    try testing.expect(std.mem.find(u8, diagnostics.buffered(), "/clear") != null);
    try testing.expect(std.mem.find(u8, diagnostics.buffered(), "private") == null);
}

test "chat accepts a full CRLF line and drains oversized lines through LF or EOF" {
    var bytes: [4 * max_prompt_bytes + 64]u8 = undefined;
    var lines: Writer = .fixed(&bytes);
    try lines.splatByteAll('x', max_prompt_bytes);
    try lines.writeAll("\r\n");
    try lines.splatByteAll('x', max_prompt_bytes + 1);
    try lines.writeByte('\n');
    try lines.splatByteAll('x', max_prompt_bytes + 2);
    try lines.writeAll("/exit\nok\n");
    try lines.splatByteAll('x', max_prompt_bytes + 3);
    var source: Reader = .fixed(lines.buffered());
    var buffer: [max_prompt_bytes + 2]u8 = undefined;
    var input = source.limited(.unlimited, &buffer);
    var replies: [64]u8 = undefined;
    var feedback: [256]u8 = undefined;
    var out: Writer = .fixed(&replies);
    var diagnostics: Writer = .fixed(&feedback);
    var session: TestSession = .{};
    try run(&input.interface, &out, &diagnostics, false, "CPU", &session);
    try testing.expectEqualStrings(std.fmt.comptimePrint("1:{d}\n2:2\n", .{max_prompt_bytes}), out.buffered());
    try testing.expectEqual(3, std.mem.countScalar(u8, diagnostics.buffered(), '\n'));
}

test "chat propagates failed terminal IO, timeout and fatal session errors" {
    var session: TestSession = .{};
    var input: Reader = .failing;
    var out: Writer = .failing;
    var diagnostics: Writer = .failing;
    try testing.expectError(error.ReadFailed, run(&input, &out, &diagnostics, false, "CPU", &session));
    input = .fixed("hi");
    try testing.expectError(error.WriteFailed, run(&input, &out, &diagnostics, false, "CPU", &session));
    input = .fixed("timeout\n");
    try testing.expectError(error.Timeout, run(&input, &out, &diagnostics, false, "CPU", &session));
    input = .fixed("offline\n");
    try testing.expectError(error.AdapterUnavailable, run(&input, &out, &diagnostics, false, "CPU", &session));
}

test "reply stream flushes complete text and joins code points across tokens" {
    var bytes: [64]u8 = undefined;
    var out: Writer = .fixed(&bytes);
    var stream: Stream = .{ .out = &out };
    try stream.write("A\t\xe2");
    try stream.write("\x82");
    try testing.expectEqualStrings("A\t", out.buffered());
    try stream.write("\xac水\xf0\x90");
    try testing.expectEqualStrings("A\t€水", out.buffered());
    try stream.write("\x8d\x88\n");
    try stream.finish();
    try testing.expectEqualStrings("A\t€水𐍈\n", out.buffered());

    var sink: Writer.Discarding = .init(&bytes);
    stream = .{ .out = &sink.writer };
    try stream.write("ok\xc3");
    try testing.expectEqual(2, sink.count);
    try testing.expectError(error.InvalidResponse, stream.finish());
}

test "reply stream blocks terminal controls and malformed Unicode before output" {
    var bytes: [64]u8 = undefined;
    var out: Writer = .fixed(&bytes);
    for ([_][]const u8{ "\x00", "\x1b[2J", "\x1f", "\r", "\x7f", "\xc2\x80", "\xc2\x9f", "\x80", "\xc0\xaf", "\xed\xa0\x80", "\xf4\x90\x80\x80" }) |bad| {
        var stream: Stream = .{ .out = &out };
        try testing.expectError(error.InvalidResponse, stream.write(bad));
    }
    var split: Stream = .{ .out = &out };
    try split.write("\xc2");
    try testing.expectError(error.InvalidResponse, split.write("\x9b2J"));
    try testing.expectEqualStrings("", out.buffered());
    var failed: Writer = .failing;
    var broken: Stream = .{ .out = &failed };
    try testing.expectError(error.WriteFailed, broken.write("hello"));
}

pub const max_prompt_bytes = 16 * 1024;
const line_too_long = "Prompt exceeds 16 KiB. Try a shorter prompt.\n";
const help =
    \\Enter one message per line. /help shows these commands.
    \\/clear forgets the conversation. /exit, /quit or Ctrl+D ends chat.
    \\
;

fn send(out: *Writer, text: []const u8) Writer.Error!void {
    try out.writeAll(text);
    try out.flush();
}

/// The reader needs room for max_prompt_bytes plus CRLF. Prompts are borrowed
/// only for the duration of respond; the session owns its conversation state.
pub fn run(reader: *Reader, out: *Writer, diagnostics: *Writer, interactive: bool, backend: []const u8, session: anytype) !void {
    const feedback = if (interactive) out else diagnostics;
    if (interactive) try out.print("LFM3-Omni ({s})  /help  /clear  /exit\n", .{backend});
    while (true) {
        if (interactive) try send(out, "> ");
        const raw = (reader.takeDelimiter('\n') catch |err| switch (err) {
            error.ReadFailed => return err,
            error.StreamTooLong => {
                try send(diagnostics, line_too_long);
                _ = reader.discardDelimiterInclusive('\n') catch |e| switch (e) {
                    error.ReadFailed => return e,
                    error.EndOfStream => return,
                };
                continue;
            },
        }) orelse {
            if (interactive) try send(out, "\n");
            return;
        };
        const line = std.mem.cutSuffix(u8, raw, "\r") orelse raw;
        if (line.len > max_prompt_bytes) {
            try send(diagnostics, line_too_long);
            continue;
        }
        const prompt = std.mem.trim(u8, line, &std.ascii.whitespace);
        if (prompt.len == 0) continue;
        if (!std.unicode.utf8ValidateSlice(prompt)) {
            try send(diagnostics, "Prompt must be valid UTF-8.\n");
            continue;
        }
        if (std.mem.eql(u8, prompt, "/exit") or std.mem.eql(u8, prompt, "/quit")) return;
        if (std.mem.eql(u8, prompt, "/help")) {
            try send(feedback, help);
            continue;
        }
        if (std.mem.eql(u8, prompt, "/clear")) {
            session.clear();
            try send(feedback, "Conversation cleared.\n");
            continue;
        }

        var reply: Reply = .{ .out = out };
        session.respond(prompt, &reply.writer) catch |err| {
            const message: []const u8 = switch (@as(anyerror, err)) {
                error.InvalidRequest => "Invalid prompt.\n",
                error.OversizedPrompt => "Context limit reached. Try a shorter prompt or /clear.\n",
                error.InvalidResponse => "Invalid model response.\n",
                error.OversizedResponse => "Model response too long.\n",
                else => return err,
            };
            if (reply.started) try send(out, "\n");
            try send(diagnostics, message);
            continue;
        };
        try send(out, "\n");
    }
}

// A rejected turn needs no framing on stdout, but an interrupted reply must
// not run into the next one. Forward flushes without buffering a second copy.
const Reply = struct {
    out: *Writer,
    started: bool = false,
    writer: Writer = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = &.{} },

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const self: *Reply = @alignCast(@fieldParentPtr("writer", w));
        const n = try self.out.writeSplat(data, splat);
        if (n != 0) self.started = true;
        return n;
    }

    fn flush(w: *Writer) Writer.Error!void {
        const self: *Reply = @alignCast(@fieldParentPtr("writer", w));
        try self.out.flush();
    }
};

/// One stream per reply. Only a complete, validated code point can reach the
/// terminal, even when the tokenizer splits it over multiple pieces.
pub const Stream = struct {
    out: *Writer,
    pending: [4]u8 = undefined,
    len: u3 = 0,

    pub fn write(self: *Stream, piece: []const u8) error{ WriteFailed, InvalidResponse }!void {
        var ascii_start: usize = 0;
        for (piece, 0..) |byte, i| {
            if (self.len == 0) {
                switch (byte) {
                    '\t', '\n', ' '...'~' => continue,
                    0xc2...0xf4 => try self.out.writeAll(piece[ascii_start..i]),
                    else => return error.InvalidResponse,
                }
            } else if (byte & 0xc0 != 0x80) return error.InvalidResponse;
            ascii_start = i + 1;
            self.pending[self.len] = byte;
            self.len += 1;
            const size = std.unicode.utf8ByteSequenceLength(self.pending[0]) catch unreachable;
            if (self.len != size) continue;
            const scalar = self.pending[0..size];
            // U+0080..U+009F are C1 controls, including CSI and OSC.
            if (!std.unicode.utf8ValidateSlice(scalar) or (scalar[0] == 0xc2 and scalar[1] < 0xa0)) return error.InvalidResponse;
            try self.out.writeAll(scalar);
            self.len = 0;
        }
        try send(self.out, piece[ascii_start..]);
    }

    pub fn finish(self: *Stream) error{InvalidResponse}!void {
        if (self.len != 0) return error.InvalidResponse;
    }
};
