const std = @import("std");
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const testing = std.testing;
const io = testing.io;
const path = "synthetic.gguf";

// Wire IDs and sizes here are deliberately independent of the loader.
const Field = struct { key: []const u8, kind: u32, payload: []const u8 };
const Descriptor = struct {
    name: []const u8 = "weight",
    dims: []const u64 = &.{ 32, 2 },
    kind: u32 = 2,
    offset: u64 = 0,
};
const bias: Descriptor = .{ .name = "bias", .dims = &.{3}, .kind = 0, .offset = 64 };
const Fixture = struct {
    magic: *const [4]u8 = "GGUF",
    version: u32 = 3,
    tensor_count: u64 = 2,
    metadata_count: ?u64 = null,
    arch: ?[]const u8 = "reference",
    alignment: ?u32 = 64,
    extra: []const Field = &.{},
    first: Descriptor = .{},
    second: Descriptor = bias,
    pad: u8 = 0,

    fn write(self: Fixture, buffer: []u8) ![]const u8 {
        var w = std.Io.Writer.fixed(buffer);
        try w.writeAll(self.magic);
        try w.writeInt(u32, self.version, .little);
        try w.writeInt(u64, self.tensor_count, .little);
        const count = self.extra.len + @as(usize, @intFromBool(self.arch != null)) + @intFromBool(self.alignment != null);
        try w.writeInt(u64, self.metadata_count orelse count, .little);
        if (self.arch) |arch| {
            try putString(&w, "general.architecture");
            try w.writeInt(u32, 8, .little);
            try putString(&w, arch);
        }
        if (self.alignment) |alignment| {
            try putString(&w, "general.alignment");
            try w.writeInt(u32, 4, .little);
            try w.writeInt(u32, alignment, .little);
        }
        for (self.extra) |field| {
            try putString(&w, field.key);
            try w.writeInt(u32, field.kind, .little);
            try w.writeAll(field.payload);
        }
        for ([_]Descriptor{ self.first, self.second }) |desc| {
            try putString(&w, desc.name);
            try w.writeInt(u32, @intCast(desc.dims.len), .little);
            for (desc.dims) |dim| try w.writeInt(u64, dim, .little);
            try w.writeInt(u32, desc.kind, .little);
            try w.writeInt(u64, desc.offset, .little);
        }
        const boundary: usize = if (self.alignment == null) 32 else 64;
        try w.splatByteAll(self.pad, (boundary - w.end % boundary) % boundary);
        try w.splatByteAll(0x5a, 36);
        try w.splatByteAll(0, 28);
        try w.writeAll(&.{ 0, 0, 128, 63, 0, 0, 0, 64, 0, 0, 64, 64 });
        return w.buffered();
    }
};

fn putString(w: *std.Io.Writer, value: []const u8) !void {
    try w.writeInt(u64, value.len, .little);
    try w.writeAll(value);
}

fn save(dir: std.Io.Dir, bytes: []const u8) !void {
    try dir.writeFile(io, .{ .sub_path = path, .data = bytes });
}

fn reject(dir: std.Io.Dir, fixture: Fixture, expected: gguf.Error) !void {
    var buffer: [2048]u8 = undefined;
    try save(dir, try fixture.write(&buffer));
    try testing.expectError(expected, gguf.Model.load(testing.allocator, io, path, .{ .dir = dir }));
}

// Check the kernel's actual map permissions, not just the type of the exposed slice.
fn expectReadOnlyPrivate(address: usize) !void {
    const maps = try std.Io.Dir.openFileAbsolute(io, "/proc/self/maps", .{});
    defer maps.close(io);
    var buffer: [8192]u8 = undefined;
    var reader = maps.reader(io, &buffer);
    while (try reader.interface.takeDelimiter('\n')) |line| {
        var columns = std.mem.tokenizeScalar(u8, line, ' ');
        const bounds = std.mem.cutScalar(u8, columns.next().?, '-') orelse return error.InvalidMap;
        const start = try std.fmt.parseUnsigned(usize, bounds[0], 16);
        const end = try std.fmt.parseUnsigned(usize, bounds[1], 16);
        if (start <= address and address < end) {
            try testing.expectEqualStrings("r--p", columns.next().?);
            try testing.expectEqual(0, try std.fmt.parseUnsigned(u64, columns.next().?, 16));
            return;
        }
    }
    return error.MappingNotFound;
}

test "GGUF owns metadata and exposes read-only private zero-copy tensor views" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture: Fixture = .{ .extra = &.{
        .{ .key = "test.flag", .kind = 7, .payload = "\x01" },
        .{ .key = "test.scores", .kind = 9, .payload = "\x06\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\x3f\x00\x00\x00\xc0" },
        .{ .key = "test.nested", .kind = 9, .payload = "\x09\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00" ++
            "\x08\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00abc" },
    } };
    var buffer: [2048]u8 = undefined;
    const bytes = try fixture.write(&buffer);
    try save(tmp.dir, bytes);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    var model = try gguf.Model.load(testing.allocator, io, path, .{
        .dir = tmp.dir,
        .expected_size = bytes.len,
        .expected_sha256 = digest,
        .required_architecture = "reference",
        .required_tensors = &.{ .{ .name = "weight", .dims = &.{ 32, 2 }, .dtype = .Q4_0 }, .{ .name = "bias" } },
    });
    defer model.deinit();
    try testing.expectEqual(bytes.len, model.fileSize());
    try testing.expectEqual(bytes.len - 76, model.data_offset);
    try testing.expectEqual(64, model.alignment);
    try testing.expectEqual(0, @intFromPtr(model.mapping.ptr) % std.heap.pageSize());
    try expectReadOnlyPrivate(@intFromPtr(model.mapping.ptr));
    try testing.expectEqualStrings("reference", model.architecture().?);
    try testing.expectEqual(5, model.metadataCount());
    try testing.expectEqualStrings("general.alignment", model.metadataAt(1).?.key);
    try testing.expectEqual(64, model.metadataAt(1).?.value.uint32);
    try testing.expect(model.metadata("test.flag").?.boolean);
    try testing.expectEqualSlices(f32, &.{ 1, -2 }, model.metadata("test.scores").?.array.float32);
    try testing.expectEqualStrings("abc", model.metadata("test.nested").?.array.array[0].string[0]);
    try testing.expect(model.metadata("absent") == null and model.metadataAt(5) == null);
    try testing.expectEqual(2, model.tensorCount());
    const weight = model.tensorAt(0).?;
    try testing.expectEqualStrings("weight", weight.name);
    try testing.expectEqualSlices(u64, &.{ 32, 2 }, weight.dims);
    try testing.expectEqual(tensor.DataType.Q4_0, weight.dtype);
    try testing.expectEqual(36, weight.byte_len);
    try testing.expectEqual(model.data_offset, weight.offset);
    try testing.expectEqualSlices(u8, &@as([36]u8, @splat(0x5a)), weight.data);
    try testing.expect(weight.data.ptr == model.mapping.ptr + model.data_offset);
    try testing.expect(weight.data.ptr == model.findTensor("weight").?.data.ptr);
    const b = model.findTensor("bias").?;
    try testing.expectEqual(tensor.DataType.F32, b.dtype);
    try testing.expectEqual(12, b.data.len);
    try testing.expect(b.data.ptr == model.mapping.ptr + model.data_offset + 64);
    try testing.expectEqualSlices(u8, bytes[bytes.len - 12 ..], b.data);
    try testing.expect(model.findTensor("absent") == null and model.tensorAt(2) == null);
    const start = @intFromPtr(model.mapping.ptr);
    for ([_]usize{ @intFromPtr(weight.name.ptr), @intFromPtr(weight.dims.ptr), @intFromPtr(model.architecture().?.ptr) }) |addr| {
        try testing.expect(addr < start or addr >= start + model.mapping.len);
    }
}

test "GGUF defaults alignment and preserves an unsorted tensor directory" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [1024]u8 = undefined;
    const fixture: Fixture = .{ .alignment = null, .arch = null, .first = bias, .second = .{} };
    try save(tmp.dir, try fixture.write(&buffer));
    var model = try gguf.Model.load(testing.allocator, io, path, .{ .dir = tmp.dir });
    defer model.deinit();
    try testing.expectEqual(32, model.alignment);
    try testing.expect(model.architecture() == null);
    try testing.expectEqualStrings("bias", model.tensorAt(0).?.name);
    try testing.expectEqual(0x5a, model.tensorAt(1).?.data[0]);
}

test "GGUF rejects corrupt headers, unbounded counts and every truncated prefix" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try reject(tmp.dir, .{ .magic = "gguf" }, error.BadMagic);
    try reject(tmp.dir, .{ .version = 1 }, error.UnsupportedVersion);
    try reject(tmp.dir, .{ .version = 4 }, error.UnsupportedVersion);
    try reject(tmp.dir, .{ .version = 0x03000000 }, error.UnsupportedEndian);
    try reject(tmp.dir, .{ .tensor_count = 0 }, error.EmptyModel);
    try reject(tmp.dir, .{ .tensor_count = std.math.maxInt(u64) }, error.LimitExceeded);
    try reject(tmp.dir, .{ .metadata_count = std.math.maxInt(u64) }, error.LimitExceeded);
    try reject(tmp.dir, .{ .pad = 1 }, error.InvalidPadding);
    var buffer: [1024]u8 = undefined;
    const bytes = try (Fixture{}).write(&buffer);
    for (0..bytes.len) |end| {
        try save(tmp.dir, bytes[0..end]);
        try testing.expectError(error.Truncated, gguf.Model.load(testing.allocator, io, path, .{ .dir = tmp.dir }));
    }
}

test "GGUF rejects duplicate, malformed and unbounded metadata" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cases = [_]struct { Field, gguf.Error }{
        .{ .{ .key = "general.alignment", .kind = 4, .payload = "\x20\x00\x00\x00" }, error.DuplicateMetadataKey },
        .{ .{ .key = "", .kind = 0, .payload = "x" }, error.InvalidKey },
        .{ .{ .key = "bad..key", .kind = 0, .payload = "x" }, error.InvalidKey },
        .{ .{ .key = "a\x00b", .kind = 0, .payload = "x" }, error.InvalidKey },
        .{ .{ .key = "test", .kind = 13, .payload = "" }, error.UnknownMetadataType },
        .{ .{ .key = "test", .kind = 7, .payload = "\x02" }, error.InvalidBoolean },
        .{ .{ .key = "test", .kind = 8, .payload = &@as([8]u8, @splat(0xff)) }, error.LimitExceeded },
        .{ .{ .key = "test", .kind = 8, .payload = "\x01\x00\x00\x00\x00\x00\x00\x00\xff" }, error.InvalidUtf8 },
        .{ .{ .key = "test", .kind = 9, .payload = &@as([4]u8, @splat(0xff)) }, error.UnknownMetadataType },
        .{ .{ .key = "test", .kind = 9, .payload = &([_]u8{ 0, 0, 0, 0 } ++ @as([8]u8, @splat(0xff))) }, error.LimitExceeded },
        .{ .{ .key = "test", .kind = 9, .payload = "\x07\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x02" }, error.InvalidBoolean },
        .{ .{ .key = "test", .kind = 9, .payload = std.mem.asBytes(&@as([9][12]u8, @splat("\x09\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00".*))) }, error.LimitExceeded },
    };
    for (cases) |case| try reject(tmp.dir, .{ .extra = &.{case[0]} }, case[1]);
    try reject(tmp.dir, .{ .alignment = 0 }, error.InvalidAlignment);
    try reject(tmp.dir, .{ .alignment = 24 }, error.InvalidAlignment);
    try reject(tmp.dir, .{ .alignment = null, .extra = &.{.{ .key = "general.alignment", .kind = 0, .payload = "x" }} }, error.InvalidAlignment);
    try reject(tmp.dir, .{ .arch = "" }, error.InvalidArchitecture);
    try reject(tmp.dir, .{ .arch = null, .extra = &.{.{ .key = "general.architecture", .kind = 0, .payload = "x" }} }, error.InvalidArchitecture);
}

test "GGUF rejects invalid names, shapes, row blocks, types and tensor extents" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cases = [_]struct { Descriptor, gguf.Error }{
        .{ .{ .name = "bias" }, error.DuplicateTensorName },
        .{ .{ .name = "" }, error.InvalidTensorName },
        .{ .{ .name = "a\x00b" }, error.InvalidTensorName },
        .{ .{ .name = &@as([65]u8, @splat('x')) }, error.LimitExceeded },
        .{ .{ .dims = &.{} }, error.InvalidShape },
        .{ .{ .dims = &.{ 1, 1, 1, 1, 1 } }, error.InvalidShape },
        .{ .{ .dims = &.{ 32, 0 } }, error.InvalidShape },
        .{ .{ .dims = &.{ 16, 2 } }, error.IncompleteBlock },
        .{ .{ .dims = &.{ 32, std.math.maxInt(u64) } }, error.Overflow },
        .{ .{ .kind = 0, .dims = &.{std.math.maxInt(u64)} }, error.Overflow },
        .{ .{ .kind = 4 }, error.UnknownTensorType },
        .{ .{ .kind = 0xffffffff }, error.UnknownTensorType },
        .{ .{ .offset = 1 }, error.MisalignedOffset },
        .{ .{ .offset = std.math.maxInt(u64) - 63 }, error.Overflow },
        .{ .{ .offset = 128 }, error.Truncated },
        .{ .{ .kind = 0, .dims = &.{17} }, error.OverlappingTensors },
    };
    for (cases) |case| try reject(tmp.dir, .{ .first = case[0] }, case[1]);
    try reject(tmp.dir, .{ .second = .{ .name = "other" } }, error.OverlappingTensors);
    try reject(tmp.dir, .{ .first = bias, .second = .{ .kind = 0, .dims = &.{17} } }, error.OverlappingTensors);
}

test "GGUF enforces pinned file identity, architecture and graph requirements" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [1024]u8 = undefined;
    try save(tmp.dir, try (Fixture{}).write(&buffer));
    const cases = [_]struct { gguf.LoadOptions, gguf.Error }{
        .{ .{ .expected_size = 1 }, error.FileMismatch },
        .{ .{ .expected_sha256 = @as([32]u8, @splat(0)) }, error.FileMismatch },
        .{ .{ .required_architecture = "other" }, error.ArchitectureMismatch },
        .{ .{ .required_tensors = &.{.{ .name = "missing" }} }, error.MissingTensor },
        .{ .{ .required_tensors = &.{.{ .name = "weight", .dims = &.{64} }} }, error.TensorMismatch },
        .{ .{ .required_tensors = &.{.{ .name = "weight", .dtype = .Q8_0 }} }, error.TensorMismatch },
    };
    for (cases) |case| {
        var options = case[0];
        options.dir = tmp.dir;
        try testing.expectError(case[1], gguf.Model.load(testing.allocator, io, path, options));
    }
    try save(tmp.dir, try (Fixture{ .arch = null }).write(&buffer));
    try testing.expectError(error.ArchitectureMismatch, gguf.Model.load(testing.allocator, io, path, .{ .dir = tmp.dir, .required_architecture = "reference" }));
    try testing.expectError(error.OpenFailed, gguf.Model.load(testing.allocator, io, "missing", .{ .dir = tmp.dir }));
    try testing.expectError(error.NotRegularFile, gguf.Model.load(testing.allocator, io, ".", .{ .dir = tmp.dir }));
}

fn loadWithAllocator(allocator: std.mem.Allocator, dir: std.Io.Dir) !void {
    var model = try gguf.Model.load(allocator, io, path, .{ .dir = dir });
    defer model.deinit();
    try testing.expectEqual(36, model.findTensor("weight").?.data.len);
}

test "GGUF releases partially loaded inventories on allocation failure" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [1024]u8 = undefined;
    try save(tmp.dir, try (Fixture{ .first = bias, .second = .{} }).write(&buffer));
    try testing.checkAllAllocationFailures(testing.allocator, loadWithAllocator, .{tmp.dir});
}

test "GGUF v2 reads large tokenizer strings across positional refills" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var payload: [24 * 1024]u8 = undefined;
    var writer = std.Io.Writer.fixed(&payload);
    try writer.writeInt(u32, 8, .little);
    try writer.writeInt(u64, 3, .little);
    try putString(&writer, "begin");
    try writer.writeInt(u64, 20_000, .little);
    try writer.splatByteAll('x', 20_000);
    try putString(&writer, "end");
    const fixture: Fixture = .{ .version = 2, .extra = &.{
        .{ .key = "tokenizer.ggml.tokens", .kind = 9, .payload = writer.buffered() },
        .{ .key = "test.signed", .kind = 11, .payload = "\xfe\xff\xff\xff\xff\xff\xff\xff" },
    } };
    var buffer: [24 * 1024]u8 = undefined;
    try save(tmp.dir, try fixture.write(&buffer));
    var model = try gguf.Model.load(testing.allocator, io, path, .{ .dir = tmp.dir });
    defer model.deinit();
    const tokens = model.metadata("tokenizer.ggml.tokens").?.array.string;
    try testing.expectEqualStrings("begin", tokens[0]);
    try testing.expectEqual(20_000, tokens[1].len);
    try testing.expect(std.mem.allEqual(u8, tokens[1], 'x'));
    try testing.expectEqualStrings("end", tokens[2]);
    try testing.expectEqual(-2, model.metadata("test.signed").?.int64);
    try testing.expectEqual(0x5a, model.findTensor("weight").?.data[0]);
}
