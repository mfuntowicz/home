const std = @import("std");
const safetensors = @import("safetensors.zig");
const testing = std.testing;

fn fixture(buffer: []u8, header: []const u8, data: []const u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buffer);
    const padding = (8 - header.len % 8) % 8;
    try w.writeInt(u64, header.len + padding, .little);
    try w.writeAll(header);
    try w.splatByteAll(' ', padding);
    try w.writeAll(data);
    return w.buffered();
}

// Neither JSON member order nor lexical order follows the payload order.
const header_unordered =
    \\{"a.bias":{"data_offsets":[24,32],"shape":[2],"dtype":"F32"},
    \\ "__metadata__":{"format":"pt","x":"not a tensor"},
    \\ "x":{"dtype":"F32","shape":[2,3],"data_offsets":[0,24]}}
;
const payload = "\x00\x00\x80\x3f\x00\x00\x20\xc0\x00\x00\x00\x00" ++
    "\x00\x00\x50\x40\x00\x00\x80\xc0\x00\x00\x00\x3f" ++
    "\x00\x00\x00\x3e\x00\x00\x00\xc1";

test "safetensors borrow unaligned little-endian F32 views by name and exact shape" {
    var buffer: [512]u8 align(8) = undefined;
    const bytes = try fixture(buffer[1..], header_unordered, payload);
    const data = bytes[bytes.len - payload.len ..];
    var file = try safetensors.File.parse(testing.allocator, bytes);
    defer file.deinit();

    const values = try file.floats("x", &.{ 2, 3 });
    try testing.expect(@TypeOf(values) == []align(1) const f32);
    try testing.expect(std.mem.sliceAsBytes(values).ptr == data.ptr);
    const expected = [_]f32{ 1, -2.5, 0, 3.25, -4, 0.5 };
    try testing.expectEqual(expected.len, values.len);
    for (expected, values) |want, got| try testing.expectEqual(want, got);
    const bias = try file.floats("a.bias", &.{2});
    try testing.expect(std.mem.sliceAsBytes(bias).ptr == data.ptr + 24);
    try testing.expectEqual(2, bias.len);
    try testing.expectEqual(@as(f32, 0.125), bias[0]);
    try testing.expectEqual(@as(f32, -8), bias[1]);

    try testing.expectError(error.MissingTensor, file.floats("X", &.{ 2, 3 }));
    try testing.expectError(error.MissingTensor, file.floats("__metadata__", &.{2}));
    try testing.expectError(error.TensorMismatch, file.floats("x", &.{ 3, 2 }));
    try testing.expectError(error.TensorMismatch, file.floats("x", &.{6}));
    try testing.expectError(error.TensorMismatch, file.floats("x", &.{2}));
}

const header_empty =
    \\{"\u0057":{"dtype":"F\u0033\u0032","shape":[],"data_offsets":[0,4]},
    \\ "__metadata__":{"source":"a\"b"},
    \\ "empty":{"dtype":"F32","shape":[2,0],"data_offsets":[0,0]},
    \\ "tail":{"dtype":"F32","shape":[0],"data_offsets":[4,4]}}
;

test "safetensors distinguish scalars from empty tensors at shared boundaries" {
    var buffer: [512]u8 = undefined;
    const bytes = try fixture(&buffer, header_empty, payload[0..4]);
    var file = try safetensors.File.parse(testing.allocator, bytes);
    defer file.deinit();
    const scalar = try file.floats("W", &.{});
    try testing.expectEqual(1, scalar.len);
    try testing.expectEqual(@as(f32, 1), scalar[0]);
    try testing.expectEqual(0, (try file.floats("empty", &.{ 2, 0 })).len);
    try testing.expectEqual(0, (try file.floats("tail", &.{0})).len);
    try testing.expectError(error.TensorMismatch, file.floats("empty", &.{ 0, 2 }));
    try testing.expectError(error.TensorMismatch, file.floats("W", &.{1}));
}

fn expectInvalid(bytes: []const u8) !void {
    try testing.expectError(error.InvalidSafetensors, safetensors.File.parse(testing.allocator, bytes));
}

fn reject(header: []const u8, data_len: usize) !void {
    var buffer: [512]u8 = undefined;
    try expectInvalid(try fixture(&buffer, header, payload[0..data_len]));
}

test "safetensors reject truncated prefixes, overflowing header lengths and malformed JSON" {
    var buffer: [512]u8 = undefined;
    const bytes = try fixture(&buffer, header_unordered, payload);
    for (0..bytes.len) |end| try expectInvalid(bytes[0..end]);
    try expectInvalid("\xff\xff\xff\xff\xff\xff\xff\xff");
    try reject("{", 0);
    try reject("[]", 0);
    try reject("{" ++ first ++ "}{}", 4);
    try reject(" {" ++ first ++ "}", 4);
    try reject("{" ++ first ++ "}\t", 4);
    try reject("{\"__metadata__\":{\"x\":\"\xff\"}}", 0);
}

const first = "\"x\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[0,4]}";

test "safetensors reject duplicate keys, invalid metadata and non-F32 descriptors" {
    try reject("{" ++ first ++ "," ++ first ++ "}", 4);
    try reject("{" ++ first ++ ",\"x\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[4,8]}}", 8);
    try reject("{" ++ first ++ ",\"\\u0078\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[4,8]}}", 8);
    try reject("{\"x\":{\"dtype\":\"F32\",\"shape\":[1],\"shape\":[1],\"data_offsets\":[0,4]}}", 4);
    try reject("{\"__metadata__\":{\"format\":7}," ++ first ++ "}", 4);
    try reject("{\"__metadata__\":{\"a\":\"1\",\"\\u0061\":\"2\"}," ++ first ++ "}", 4);
    try reject("{\"__metadata__\":{},\"__metadata__\":{}," ++ first ++ "}", 4);
    try reject("{\"x\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[0,4],\"extra\":0}}", 4);
    try reject("{\"x\":{\"shape\":[1],\"data_offsets\":[0,4]}}", 4);
    try reject("{\"x\":{\"dtype\":\"I32\",\"shape\":[1],\"data_offsets\":[0,4]}}", 4);
    try reject("{\"x\":{\"dtype\":\"F16\",\"shape\":[2],\"data_offsets\":[0,4]}}", 4);
}

fn rejectTensor(comptime shape: []const u8, comptime offsets: []const u8, data_len: usize) !void {
    try reject("{\"x\":{\"dtype\":\"F32\",\"shape\":" ++ shape ++ ",\"data_offsets\":" ++ offsets ++ "}}", data_len);
}

test "safetensors validate dimensions, element products and byte counts before lookup" {
    try rejectTensor("1", "[0,4]", 4);
    try rejectTensor("[-1]", "[0,4]", 4);
    try rejectTensor("[1.5]", "[0,4]", 4);
    try rejectTensor("[1e0]", "[0,4]", 4);
    try rejectTensor("[\"1\"]", "[0,4]", 4);
    try rejectTensor("[2,3]", "[0,20]", 20);
    try rejectTensor("[2,3]", "[0,28]", 28);
    // Wrapping a dimension, element product or byte count would fit these payloads.
    try rejectTensor("[18446744073709551617]", "[0,4]", 4);
    try rejectTensor("[6148914691236517206,3]", "[0,8]", 8);
    try rejectTensor("[4611686018427387905]", "[0,4]", 4);
    const dims = "1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,";
    try rejectTensor("[" ++ dims ++ dims ++ dims ++ dims ++ "1]", "[0,4]", 4);
}

test "safetensors require integer offset pairs covering the entire payload exactly once" {
    try rejectTensor("[1]", "[0]", 4);
    try rejectTensor("[1]", "[0,4,8]", 4);
    try rejectTensor("[1]", "[-1,3]", 4);
    try rejectTensor("[1]", "[0,4.5]", 4);
    try rejectTensor("[1]", "[0,\"4\"]", 4);
    try rejectTensor("[1]", "[4,0]", 4);
    try rejectTensor("[1]", "[0,18446744073709551620]", 4);
    try rejectTensor("[1]", "[4,8]", 8);
    try rejectTensor("[1]", "[0,4]", 8);
    try reject("{" ++ first ++ ",\"y\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[8,12]}}", 12);
    try reject("{" ++ first ++ ",\"y\":{\"dtype\":\"F32\",\"shape\":[2],\"data_offsets\":[0,8]}}", 8);
    // An overlap and a hole cancel in a check that only sums byte lengths.
    try reject("{" ++ first ++ ",\"y\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[0,4]}}", 8);
}

const name = "model.safetensors";

fn loadPinned(allocator: std.mem.Allocator, dir: std.Io.Dir, size: u64, digest: [32]u8) !void {
    var mapped = try safetensors.Mapped.init(allocator, testing.io, dir, name, size, digest);
    defer mapped.deinit();
    const scalar = try mapped.file.floats("W", &.{});
    try testing.expectEqual(@as(f32, 1), scalar[0]);
}

test "safetensors retain mapped views and unwind partial ownership on allocation failure" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [512]u8 = undefined;
    const bytes = try fixture(&buffer, header_empty, payload[0..4]);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = bytes });
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    try testing.checkAllAllocationFailures(testing.allocator, loadPinned, .{ tmp.dir, bytes.len, digest });
    try tmp.dir.symLink(testing.io, name, "alias", .{ .is_directory = false });
    try testing.expectError(error.SymLinkLoop, safetensors.Mapped.init(testing.allocator, testing.io, tmp.dir, "alias", bytes.len, digest));
    try testing.expectError(error.NotRegularFile, safetensors.Mapped.init(testing.allocator, testing.io, tmp.dir, ".", bytes.len, digest));
}

test "safetensors verify size and digest before interpreting even a malformed header" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = "\x40\x00\x00\x00\x00\x00\x00\x00{}";
    try tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = bytes });
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    try testing.expectError(error.FileMismatch, loadPinned(testing.allocator, tmp.dir, bytes.len + 1, digest));
    try testing.expectError(error.FileMismatch, loadPinned(testing.allocator, tmp.dir, bytes.len, @splat(0)));
    try testing.expectError(error.InvalidSafetensors, loadPinned(testing.allocator, tmp.dir, bytes.len, digest));
}
