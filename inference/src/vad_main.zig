//! silero-vad MODEL.gguf — raw mono 16 kHz s16le to JSONL sample offsets.
const std = @import("std");
const vad = @import("speech").vad_stream;
const silero_vad = @import("speech").silero_vad;
const Io = std.Io;
const testing = std.testing;

test "silero-vad decodes signed little-endian samples and rejects a dangling low byte" {
    var input = Io.Reader.fixed(&.{ 0x00, 0x80, 0xff, 0x7f, 0xfe, 0xff, 0x01 });
    try testing.expectEqual(-32768, (try readSample(&input)).?);
    try testing.expectEqual(32767, (try readSample(&input)).?);
    try testing.expectEqual(-2, (try readSample(&input)).?);
    try testing.expectError(error.TruncatedPcm, readSample(&input));
}

test "silero-vad emits only endpoint lines and never flushes a malformed tail" {
    const path = testing.environ.getPosix("HOME_SILERO_VAD") orelse return error.SkipZigTest;
    var model = try silero_vad.Model.init(testing.allocator, testing.io, path, vad.pinned_options);
    defer model.deinit();
    var stream = try vad.Stream.init(testing.allocator, &model, .{
        .threshold = 0.016,
        .neg_threshold = 0.016,
        .min_silence_samples = 512,
    });
    defer stream.deinit();
    var lines: [64]u8 = undefined;
    var output = Io.Writer.fixed(&lines);
    var odd = Io.Reader.fixed(&.{ 0, 0, 0 });
    try testing.expectError(error.TruncatedPcm, run(&stream, &odd, &output));
    try testing.expectEqualStrings("", output.buffered());

    stream.reset();
    const silence: [3 * vad.chunk_samples * 2]u8 = @splat(0);
    var input = Io.Reader.fixed(&silence);
    try run(&stream, &input, &output);
    try testing.expectEqualStrings("{\"start\":0}\n{\"end\":992}\n", output.buffered());
}

fn readSample(input: *Io.Reader) !?i16 {
    // takeInt spans short pipe reads and leaves an incomplete sample buffered.
    return input.takeInt(i16, .little) catch |err| switch (err) {
        error.EndOfStream => {
            if (input.bufferedLen() != 0) return error.TruncatedPcm;
            return null;
        },
        error.ReadFailed => return err,
    };
}

fn emit(output: *Io.Writer, observation: vad.Observation) !void {
    const event = observation.event orelse return;
    try std.json.Stringify.value(event, .{}, output);
    try output.writeByte('\n');
    try output.flush();
}

fn run(stream: *vad.Stream, input: *Io.Reader, output: *Io.Writer) !void {
    while (try readSample(input)) |sample| {
        if (try stream.push(sample)) |observation| try emit(output, observation);
    }
    if (try stream.finish()) |tail| try emit(output, tail);
}

const usage =
    \\usage: silero-vad MODEL.gguf
    \\Read mono 16 kHz signed 16-bit little-endian PCM from stdin (no WAV header).
    \\Write {"start":N} or {"end":N} per line. N is a sample index; end is exclusive.
    \\
;

fn invalidArguments(io: Io) !void {
    try Io.File.stderr().writeStreamingAll(io, usage);
    return error.InvalidArguments;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = std.heap.smp_allocator;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    const path = args.next() orelse return invalidArguments(io);
    if (args.next() != null) return invalidArguments(io);
    if (std.mem.eql(u8, path, "--help")) return Io.File.stdout().writeStreamingAll(io, usage);

    var model = try silero_vad.Model.init(allocator, io, path, vad.pinned_options);
    defer model.deinit();
    var stream = try vad.Stream.init(allocator, &model, .{});
    defer stream.deinit();
    var pcm: [vad.chunk_samples * 2]u8 = undefined;
    defer std.crypto.secureZero(u8, &pcm);
    var line: [64]u8 = undefined;
    var input = Io.File.stdin().readerStreaming(io, &pcm);
    var output = Io.File.stdout().writerStreaming(io, &line);
    run(&stream, &input.interface, &output.interface) catch |err| {
        if (input.err) |read_error| return read_error;
        if (output.err) |write_error| return write_error;
        return err;
    };
}
