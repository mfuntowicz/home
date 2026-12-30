//! Only the pinned graphs' ModelProto → GraphProto → TensorProto initializers.
//! Graph nodes are not interpreted. All tensor views borrow the verified bytes.
const std = @import("std");
const testing = std.testing;

// ModelProto.graph.initializer: one unaligned, two-element FLOAT named w.
const example_tensor = "\x2a\x11\x08\x02\x10\x01\x42\x01w\x4a\x08\x00\x00\x80\x3f\x00\x00\x20\xc0";

test "ONNX binds little-endian float data only at the requested name and shape" {
    const model = try Model.parse("\x3a\x13" ++ example_tensor);
    const w = try model.floats("w", &.{2});
    try testing.expectEqual(@as(f32, 1), w[0]);
    try testing.expectEqual(@as(f32, -2.5), w[1]);
    try testing.expectError(error.TensorMismatch, model.floats("w", &.{ 1, 2 }));
    try testing.expectError(error.MissingTensor, model.floats("b", &.{2}));
}

test "ONNX rejects truncated, overflowing, duplicate and undersized initializers" {
    const valid = "\x3a\x13" ++ example_tensor;
    for (0..valid.len) |end| try testing.expectError(error.InvalidOnnx, Model.parse(valid[0..end]));
    try testing.expectError(error.InvalidOnnx, Model.parse("\x3a\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02"));
    try testing.expectError(error.InvalidOnnx, Model.parse("\x3a\x26" ++ example_tensor ++ example_tensor));
    const short = try Model.parse("\x3a\x0f\x2a\x0d\x08\x02\x10\x01\x42\x01w\x4a\x04\x00\x00\x80\x3f");
    try testing.expectError(error.TensorMismatch, short.floats("w", &.{2}));
}

test "a valid protobuf with a substituted graph fails the wake model pin" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "melspectrogram.onnx", .data = "\x3a\x13" ++ example_tensor });
    try testing.expectError(error.FileMismatch, load(testing.allocator, testing.io, tmp.dir, .mel));
}

pub const Floats = []align(1) const f32;
pub const timer_classes = [_][]const u8{
    "background",      "1_minute_timer",  "5_minute_timer", "10_minute_timer",
    "20_minute_timer", "30_minute_timer", "1_hour_timer",
};

pub const Head = enum {
    alexa,
    hey_jarvis,
    hey_mycroft,
    hey_rhasspy,
    timer,
    weather,

    pub fn frames(self: Head) usize {
        return switch (self) {
            .alexa, .hey_jarvis, .hey_mycroft, .hey_rhasspy => 16,
            .timer => 34,
            .weather => 22,
        };
    }

    pub fn outputs(self: Head) usize {
        return if (self == .timer) timer_classes.len else 1;
    }
};

pub const Asset = union(enum) { mel, embedding, head: Head };
const max_bytes = 2 * 1024 * 1024;

const Pin = struct {
    filename: []const u8,
    size: usize,
    sha256: [32]u8,
};

fn pin(comptime filename: []const u8, comptime size: usize, comptime hex: []const u8) Pin {
    const digest = comptime blk: {
        var bytes: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&bytes, hex) catch @compileError("invalid wake model SHA-256 pin");
        break :blk bytes;
    };
    return .{ .filename = filename, .size = size, .sha256 = digest };
}

pub fn load(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, asset: Asset) ![]u8 {
    const expected = switch (asset) {
        .mel => pin("melspectrogram.onnx", 1_087_958, "ba2b0e0f8b7b875369a2c89cb13360ff53bac436f2895cced9f479fa65eb176f"),
        .embedding => pin("embedding_model.onnx", 1_326_578, "70d164290c1d095d1d4ee149bc5e00543250a7316b59f31d056cff7bd3075c1f"),
        .head => |head| switch (head) {
            .alexa => pin("alexa_v0.1.onnx", 854_246, "6ff566a01d12670e8d9e3c59da32651db1575d17272a601b7f8a39283dfbae3e"),
            .hey_jarvis => pin("hey_jarvis_v0.1.onnx", 1_271_370, "94a13cfe60075b132f6a472e7e462e8123ee70861bc3fb58434a73712ee0d2cb"),
            .hey_mycroft => pin("hey_mycroft_v0.1.onnx", 857_691, "c2a311e8fa1338de89c31b3b46dc4dffd4af2f9a8d6ddead48893c2d301b1f18"),
            .hey_rhasspy => pin("hey_rhasspy_v0.1.onnx", 204_081, "5a9b3ed3be2910e35780e097905aa9f35a9c10038df47914cf2b3ec4d670f6ea"),
            .timer => pin("timer_v0.1.onnx", 1_742_475, "371e44535470a29248b3b8f1bbbbaf2525c86417fd8f75c67fcf02ae0b9626df"),
            .weather => pin("weather_v0.1.onnx", 1_149_158, "8441da8e746899e8d969528d5bad5651cdd563079c05962788f77753041f60e7"),
        },
    };
    const file = try dir.openFile(io, expected.filename, .{ .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.NotRegularFile;
    if (stat.size != expected.size) return error.FileMismatch;
    const bytes = try a.alloc(u8, expected.size);
    errdefer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.Truncated;
    var actual: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &actual, .{});
    if (!std.mem.eql(u8, &expected.sha256, &actual)) return error.FileMismatch;
    return bytes;
}

const Field = struct {
    tag: u32,
    number: u64 = 0,
    payload: []const u8 = &.{},
};

const Reader = struct {
    rest: []const u8,

    fn take(self: *Reader, len: u64) ![]const u8 {
        if (len > self.rest.len) return error.InvalidOnnx;
        const n: usize = @intCast(len);
        const bytes = self.rest[0..n];
        self.rest = self.rest[n..];
        return bytes;
    }

    fn varint(self: *Reader) !u64 {
        var shift: u6 = 0;
        var value: u64 = 0;
        while (true) : (shift += 7) {
            const byte = (try self.take(1))[0];
            if (shift == 63 and byte > 1) return error.InvalidOnnx;
            value |= @as(u64, byte & 127) << shift;
            if (byte < 128) return value;
        }
    }

    fn next(self: *Reader) !?Field {
        if (self.rest.len == 0) return null;
        const tag = try self.varint();
        if (tag < 8 or tag > std.math.maxInt(u32)) return error.InvalidOnnx;
        var field: Field = .{ .tag = @intCast(tag) };
        switch (tag & 7) {
            0 => field.number = try self.varint(),
            1 => field.payload = try self.take(8),
            2 => {
                const len = try self.varint();
                field.payload = try self.take(len);
            },
            5 => field.payload = try self.take(4),
            else => return error.InvalidOnnx,
        }
        return field;
    }
};

const Tensor = struct {
    name: []const u8 = &.{},
    dims: [4]usize = undefined,
    rank: usize = 0,
    dtype: u64 = 0,
    data: []const u8 = &.{},

    fn dimension(self: *Tensor, value: u64) !void {
        if (self.rank == self.dims.len or value == 0 or value > max_bytes) return error.InvalidOnnx;
        self.dims[self.rank] = @intCast(value);
        self.rank += 1;
    }

    fn parse(bytes: []const u8) !Tensor {
        var fields: Reader = .{ .rest = bytes };
        var tensor: Tensor = .{};
        while (try fields.next()) |field| switch (field.tag) {
            8 => try tensor.dimension(field.number),
            10 => {
                var dims: Reader = .{ .rest = field.payload };
                while (dims.rest.len != 0) try tensor.dimension(try dims.varint());
            },
            16 => tensor.dtype = field.number,
            66 => tensor.name = field.payload,
            34, 37, 74 => { // packed float_data, scalar float_data or raw_data
                if (tensor.data.len != 0) return error.InvalidOnnx;
                tensor.data = field.payload;
            },
            26, 106 => return error.InvalidOnnx, // no segments or external paths
            112 => if (field.number != 0) return error.InvalidOnnx,
            else => {},
        };
        if (tensor.name.len == 0 or tensor.name.len > 96 or tensor.dtype == 0) return error.InvalidOnnx;
        return tensor;
    }
};

pub const Model = struct {
    initializers: [42]Tensor = undefined,
    count: usize = 0,

    pub fn parse(bytes: []const u8) !Model {
        if (@import("builtin").cpu.arch.endian() != .little) return error.UnsupportedEndian;
        if (bytes.len > max_bytes) return error.LimitExceeded;
        var model: Model = .{};
        var fields: Reader = .{ .rest = bytes };
        var graph: ?Reader = null;
        while (try fields.next()) |field| {
            if (field.tag != 58) continue; // ModelProto.graph
            if (graph != null) return error.InvalidOnnx;
            graph = .{ .rest = field.payload };
        }
        var nodes = graph orelse return error.InvalidOnnx;
        while (try nodes.next()) |field| {
            if (field.tag != 42) continue; // GraphProto.initializer
            if (model.count == model.initializers.len) return error.InvalidOnnx;
            const tensor = try Tensor.parse(field.payload);
            for (model.initializers[0..model.count]) |prev| {
                if (std.mem.eql(u8, prev.name, tensor.name)) return error.InvalidOnnx;
            }
            model.initializers[model.count] = tensor;
            model.count += 1;
        }
        if (model.count == 0) return error.InvalidOnnx;
        return model;
    }

    pub fn floats(self: *const Model, name: []const u8, shape: []const usize) !Floats {
        for (self.initializers[0..self.count]) |*tensor| {
            if (!std.mem.eql(u8, name, tensor.name)) continue;
            if (tensor.dtype != 1 or !std.mem.eql(usize, shape, tensor.dims[0..tensor.rank])) return error.TensorMismatch;
            var size: usize = @sizeOf(f32);
            for (shape) |dim| {
                if (dim > max_bytes / size) return error.TensorMismatch;
                size *= dim;
            }
            if (tensor.data.len != size) return error.TensorMismatch;
            return std.mem.bytesAsSlice(f32, tensor.data);
        }
        return error.MissingTensor;
    }
};

pub fn dot(x: []const f32, weights: Floats) f32 {
    return dotGroup(1, x, .{weights})[0];
}

pub fn dotPair(x: []const f32, real: Floats, imag: Floats) [2]f32 {
    return dotGroup(2, x, .{ real, imag });
}

// All STFT and classifier reductions (including either side of the history
// ring) span whole groups of 16. The protobuf weights need not be aligned.
fn dotGroup(comptime n: usize, x: []const f32, weights: [n]Floats) [n]f32 {
    std.debug.assert(x.len % 16 == 0);
    inline for (weights) |w| std.debug.assert(w.len == x.len);
    const V = @Vector(4, f32);
    var sums: [n][4]V = @splat(@splat(@splat(0)));
    var i: usize = 0;
    while (i < x.len) : (i += 16) {
        inline for (0..4) |j| {
            const offset = i + 4 * j;
            const samples: V = x[offset..][0..4].*;
            inline for (weights, 0..) |w, k| sums[k][j] += samples * @as(V, w[offset..][0..4].*);
        }
    }
    var result: [n]f32 = undefined;
    inline for (sums, 0..) |s, k| result[k] = @reduce(.Add, (s[0] + s[1]) + (s[2] + s[3]));
    return result;
}
