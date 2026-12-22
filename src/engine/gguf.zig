//! Little-endian GGUF v2/v3 inventory and read-only Linux weight mapping.
//! Load from an immutable, versioned store. Replace files by publishing a
//! new version, never by rewriting or truncating a live mapping (SIGBUS).
const std = @import("std");
const tensor = @import("tensor.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = tensor.Error || Allocator.Error || Io.Cancelable || error{
    OpenFailed,
    StatFailed,
    ReadFailed,
    MapFailed,
    NotRegularFile,
    FileMismatch,
    FileChanged,
    BadMagic,
    UnsupportedVersion,
    UnsupportedEndian,
    EmptyModel,
    Truncated,
    LimitExceeded,
    InvalidKey,
    InvalidUtf8,
    InvalidBoolean,
    UnknownMetadataType,
    DuplicateMetadataKey,
    InvalidArchitecture,
    InvalidTensorName,
    DuplicateTensorName,
    InvalidPadding,
    MisalignedOffset,
    OverlappingTensors,
    ArchitectureMismatch,
    MissingTensor,
    TensorMismatch,
};

/// Requirements borrow from the caller only for the duration of `load`.
/// Shapes are in GGML order. Extra tensors (e.g. vision) need not be used.
pub const TensorRequirement = struct {
    name: []const u8,
    dims: ?[]const u64 = null,
    dtype: ?tensor.DataType = null,
};

/// For activation, supply the pins from the trusted release manifest and
/// graph. Omitting pins permits structural inventory, not authentication.
pub const LoadOptions = struct {
    dir: Io.Dir = .cwd(),
    expected_size: ?u64 = null,
    expected_sha256: ?[32]u8 = null,
    required_architecture: ?[]const u8 = null,
    required_tensors: []const TensorRequirement = &.{},
};

pub const MetadataType = enum(u32) {
    uint8 = 0,
    int8 = 1,
    uint16 = 2,
    int16 = 3,
    uint32 = 4,
    int32 = 5,
    float32 = 6,
    boolean = 7,
    string = 8,
    array = 9,
    uint64 = 10,
    int64 = 11,
    float64 = 12,
};

/// Compact typed slices, including arrays of tokenizer strings. Boolean
/// array elements are canonical bytes (0 or 1), never unchecked Zig bools.
pub const Array = union(MetadataType) {
    uint8: []const u8,
    int8: []const i8,
    uint16: []const u16,
    int16: []const i16,
    uint32: []const u32,
    int32: []const i32,
    float32: []const f32,
    boolean: []const u8,
    string: []const []const u8,
    array: []const Array,
    uint64: []const u64,
    int64: []const i64,
    float64: []const f64,
};

pub const Value = union(MetadataType) {
    uint8: u8,
    int8: i8,
    uint16: u16,
    int16: i16,
    uint32: u32,
    int32: i32,
    float32: f32,
    boolean: bool,
    string: []const u8,
    array: Array,
    uint64: u64,
    int64: i64,
    float64: f64,
};

pub const Entry = struct { key: []const u8, value: Value };
const Fields = std.array_hash_map.String(Value);
const Tensors = std.array_hash_map.String(TensorInfo);
const TensorInfo = struct {
    dims: []const u64,
    dtype: tensor.DataType,
    offset: u64,
    byte_len: u64,
};

/// Single owner of the mapping and the load arena. All metadata and tensor
/// views borrow from this model until `deinit`; lookups allocate nothing.
pub const Model = struct {
    arena: std.heap.ArenaAllocator,
    mapping: []align(std.heap.page_size_min) const u8,
    version: u32,
    alignment: u32,
    data_offset: u64,
    fields: Fields,
    tensors: Tensors,

    /// The allocator must outlive the result. The file descriptor is closed
    /// on return; verification, parsing and mapping use that same descriptor.
    pub fn load(allocator: Allocator, io: Io, path: []const u8, options: LoadOptions) Error!Model {
        if (@import("builtin").cpu.arch.endian() != .little) return error.UnsupportedEndian;
        if (std.mem.findScalar(u8, path, 0) != null) return error.OpenFailed;
        const file = options.dir.openFile(io, path, .{ .mode = .read_only, .follow_symlinks = false }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.OpenFailed,
        };
        defer file.close(io);
        const before = try fileStat(file, io);
        if (before.kind != .file) return error.NotRegularFile;
        if (options.expected_size) |size| if (size != before.size) return error.FileMismatch;
        const size = std.math.cast(usize, before.size) orelse return error.LimitExceeded;

        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        var staging: [16 * 1024]u8 = undefined;
        var parser: Parser = .{ .file = file, .io = io, .size = size, .storage = &staging, .allocator = arena.allocator() };
        try parser.need(24);
        var magic: [4]u8 = undefined;
        try parser.read(&magic);
        if (!std.mem.eql(u8, &magic, "GGUF")) return error.BadMagic;
        const version = try parser.int(u32);
        switch (version) {
            2, 3 => {},
            0x02000000, 0x03000000 => return error.UnsupportedEndian,
            else => return error.UnsupportedVersion,
        }
        const tensor_count = try parser.count(65_536);
        const field_count = try parser.count(16_384);
        if (tensor_count == 0) return error.EmptyModel;
        try parser.need(field_count * min_field_bytes + tensor_count * min_tensor_bytes);
        const fields = try parser.readFields(field_count);
        const alignment = try readAlignment(fields);
        try validateArchitecture(fields, options.required_architecture);
        const tensors = try parser.readTensors(tensor_count, alignment);
        const data_offset = try tensor.alignForward(parser.pos, alignment);
        try parser.padding(data_offset);
        try validateRanges(allocator, tensors.values(), data_offset, size);
        for (options.required_tensors) |required| {
            const info = tensors.get(required.name) orelse return error.MissingTensor;
            if (required.dtype) |dtype| if (info.dtype != dtype) return error.TensorMismatch;
            if (required.dims) |dims| if (!std.mem.eql(u64, info.dims, dims)) return error.TensorMismatch;
        }
        if (options.expected_sha256) |digest| try verifyDigest(file, io, size, &staging, digest);
        const after = try fileStat(file, io);
        if (before.size != after.size or before.mtime.toNanoseconds() != after.mtime.toNanoseconds() or
            before.ctime.toNanoseconds() != after.ctime.toNanoseconds()) return error.FileChanged;

        // The entire file starts on a page boundary. Do not populate pages:
        // even large projector sections that the voice graph ignores stay lazy.
        const mapping = std.posix.mmap(null, size, .{ .READ = true }, .{ .TYPE = .PRIVATE }, file.handle, 0) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MapFailed,
        };
        return .{
            .arena = arena,
            .mapping = mapping,
            .version = version,
            .alignment = alignment,
            .data_offset = data_offset,
            .fields = fields,
            .tensors = tensors,
        };
    }

    /// Call once after all borrowed views have been released by consumers.
    pub fn deinit(self: *Model) void {
        std.posix.munmap(self.mapping);
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn fileSize(self: *const Model) u64 {
        return self.mapping.len;
    }

    pub fn architecture(self: *const Model) ?[]const u8 {
        const value = self.metadata("general.architecture") orelse return null;
        return value.string;
    }

    pub fn metadata(self: *const Model, key: []const u8) ?Value {
        return self.fields.get(key);
    }

    pub fn metadataCount(self: *const Model) usize {
        return self.fields.count();
    }

    pub fn metadataAt(self: *const Model, index: usize) ?Entry {
        if (index >= self.metadataCount()) return null;
        return .{ .key = self.fields.keys()[index], .value = self.fields.values()[index] };
    }

    pub fn tensorCount(self: *const Model) usize {
        return self.tensors.count();
    }

    /// Directory order, independent of physical storage order.
    pub fn tensorAt(self: *const Model, index: usize) ?tensor.TensorView {
        if (index >= self.tensorCount()) return null;
        const info = self.tensors.values()[index];
        const start: usize = @intCast(info.offset);
        const len: usize = @intCast(info.byte_len);
        return .{
            .name = self.tensors.keys()[index],
            .dims = info.dims,
            .dtype = info.dtype,
            .offset = info.offset,
            .byte_len = info.byte_len,
            .data = self.mapping[start..][0..len],
        };
    }

    pub fn findTensor(self: *const Model, name: []const u8) ?tensor.TensorView {
        return self.tensorAt(self.tensors.getIndex(name) orelse return null);
    }
};

fn fileStat(file: Io.File, io: Io) Error!Io.File.Stat {
    return file.stat(io) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        else => error.StatFailed,
    };
}

fn pread(file: Io.File, io: Io, offset: u64, dest: []u8) Error!void {
    const n = file.readPositionalAll(io, dest, offset) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.ReadFailed,
    };
    if (n != dest.len) return error.Truncated;
}

fn verifyDigest(file: Io.File, io: Io, size: usize, scratch: []u8, expected: [32]u8) Error!void {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var offset: usize = 0;
    while (offset < size) {
        const chunk = scratch[0..@min(size - offset, scratch.len)];
        try pread(file, io, offset, chunk);
        hash.update(chunk);
        offset += chunk.len;
    }
    const actual = hash.finalResult();
    if (!std.mem.eql(u8, &actual, &expected)) return error.FileMismatch;
}

fn readAlignment(fields: Fields) Error!u32 {
    const field = fields.get("general.alignment") orelse return 32;
    if (field != .uint32) return error.InvalidAlignment;
    const alignment = field.uint32;
    if (alignment < 8 or !std.math.isPowerOfTwo(alignment)) return error.InvalidAlignment;
    return alignment;
}

fn validateArchitecture(fields: Fields, required: ?[]const u8) Error!void {
    const field = fields.get("general.architecture") orelse {
        if (required != null) return error.ArchitectureMismatch;
        return;
    };
    if (field != .string or field.string.len == 0) return error.InvalidArchitecture;
    for (field.string) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-' and c != '.') return error.InvalidArchitecture;
    }
    if (required) |name| if (!std.mem.eql(u8, name, field.string)) return error.ArchitectureMismatch;
}

fn lessOffset(infos: []const TensorInfo, a: usize, b: usize) bool {
    return infos[a].offset < infos[b].offset;
}

/// Convert directory-relative offsets to file offsets exactly once. Sorted
/// directories need no scratch allocation. Otherwise sort indices, not views.
fn validateRanges(allocator: Allocator, infos: []TensorInfo, base: u64, size: u64) Error!void {
    var ordered = true;
    var previous_end: u64 = base;
    for (infos) |*info| {
        info.offset = try std.math.add(u64, base, info.offset);
        if (info.offset < previous_end) ordered = false;
        previous_end = try std.math.add(u64, info.offset, info.byte_len);
        if (previous_end > size) return error.Truncated;
    }
    if (ordered) return;
    const indices = try allocator.alloc(usize, infos.len);
    defer allocator.free(indices);
    for (indices, 0..) |*index, i| index.* = i;
    std.mem.sortUnstable(usize, indices, @as([]const TensorInfo, infos), lessOffset);
    previous_end = base;
    for (indices) |index| {
        const info = infos[index];
        if (info.offset < previous_end) return error.OverlappingTensors;
        previous_end = info.offset + info.byte_len; // checked above
    }
}

const min_field_bytes = 8 + 1 + 4 + 1;
const min_tensor_bytes = 8 + 1 + 4 + 8 + 4 + 8;
const max_directory_bytes = 64 * 1024 * 1024;
const max_string_bytes = 16 * 1024 * 1024;

/// Positional read-ahead is limited to the proven directory prefix. Even the
/// final short refill cannot pull weight bytes into a metadata buffer.
const Parser = struct {
    file: Io.File,
    io: Io,
    allocator: Allocator,
    size: u64,
    storage: []u8,
    buffered: []const u8 = &.{},
    pos: u64 = 0,
    known_end: u64 = 0,
    array_budget: usize = 1_048_576,

    /// Check lower bounds *before* allocating strings, arrays or directories.
    fn need(self: *Parser, bytes: u64) Error!void {
        if (bytes > self.size - self.pos) return error.Truncated;
        if (bytes > max_directory_bytes - self.pos) return error.LimitExceeded;
        self.known_end = @max(self.known_end, self.pos + bytes);
    }

    fn read(self: *Parser, dest: []u8) Error!void {
        try self.need(dest.len);
        var out = dest;
        while (out.len != 0) {
            if (self.buffered.len == 0) {
                const n: usize = @intCast(@min(self.storage.len, self.known_end - self.pos));
                if (out.len >= n) {
                    try pread(self.file, self.io, self.pos, out);
                    self.pos += out.len;
                    return;
                }
                try pread(self.file, self.io, self.pos, self.storage[0..n]);
                self.buffered = self.storage[0..n];
            }
            const n = @min(out.len, self.buffered.len);
            @memcpy(out[0..n], self.buffered[0..n]);
            self.buffered = self.buffered[n..];
            self.pos += n;
            out = out[n..];
        }
    }

    fn int(self: *Parser, comptime T: type) Error!T {
        var bytes: [@sizeOf(T)]u8 = undefined;
        try self.read(&bytes);
        return std.mem.readInt(T, &bytes, .little);
    }

    fn count(self: *Parser, max: usize) Error!usize {
        const n = try self.int(u64);
        if (n > max) return error.LimitExceeded;
        return @intCast(n);
    }

    fn string(self: *Parser, max: usize) Error![]const u8 {
        const n = try self.count(max);
        try self.need(n);
        const bytes = try self.allocator.alloc(u8, n);
        try self.read(bytes);
        if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidUtf8;
        return bytes;
    }

    fn kind(self: *Parser) Error!MetadataType {
        return std.enums.fromInt(MetadataType, try self.int(u32)) orelse error.UnknownMetadataType;
    }

    fn readValue(self: *Parser) Error!Value {
        return switch (try self.kind()) {
            .boolean => .{ .boolean = switch (try self.int(u8)) {
                0 => false,
                1 => true,
                else => return error.InvalidBoolean,
            } },
            .string => .{ .string = try self.string(max_string_bytes) },
            .array => .{ .array = try self.readArray(0) },
            inline else => |tag| blk: {
                // The host and file have both been checked for little endian.
                var value: @FieldType(Value, @tagName(tag)) = undefined;
                try self.read(std.mem.asBytes(&value));
                break :blk @unionInit(Value, @tagName(tag), value);
            },
        };
    }

    fn readArray(self: *Parser, depth: usize) Error!Array {
        if (depth >= 8) return error.LimitExceeded;
        const element_type = try self.kind();
        const len = try self.count(self.array_budget);
        self.array_budget -= len;
        switch (element_type) {
            .string => {
                try self.need(len * 8);
                const values = try self.allocator.alloc([]const u8, len);
                for (values, 0..) |*value, i| {
                    try self.need((len - i) * 8);
                    value.* = try self.string(max_string_bytes);
                }
                return .{ .string = values };
            },
            .array => {
                try self.need(len * 12);
                const values = try self.allocator.alloc(Array, len);
                for (values) |*value| value.* = try self.readArray(depth + 1);
                return .{ .array = values };
            },
            inline else => |tag| {
                const T = if (tag == .boolean) u8 else @FieldType(Value, @tagName(tag));
                try self.need(len * @sizeOf(T));
                const values = try self.allocator.alloc(T, len);
                try self.read(std.mem.sliceAsBytes(values));
                if (tag == .boolean) {
                    for (values) |byte| if (byte > 1) return error.InvalidBoolean;
                }
                return @unionInit(Array, @tagName(tag), values);
            },
        }
    }

    fn readFields(self: *Parser, len: usize) Error!Fields {
        var fields: Fields = .empty;
        try fields.ensureTotalCapacity(self.allocator, len);
        for (0..len) |i| {
            try self.need((len - i) * min_field_bytes);
            const key = try self.string(65_535);
            var segment_empty = true;
            for (key) |c| {
                if (c == '.') {
                    if (segment_empty) return error.InvalidKey;
                    segment_empty = true;
                } else {
                    if (!std.ascii.isLower(c) and !std.ascii.isDigit(c) and c != '_') return error.InvalidKey;
                    segment_empty = false;
                }
            }
            if (segment_empty) return error.InvalidKey;
            const slot = fields.getOrPutAssumeCapacity(key);
            if (slot.found_existing) return error.DuplicateMetadataKey;
            slot.value_ptr.* = try self.readValue();
        }
        return fields;
    }

    fn readTensors(self: *Parser, len: usize, alignment: u32) Error!Tensors {
        try self.need(len * min_tensor_bytes);
        var tensors: Tensors = .empty;
        try tensors.ensureTotalCapacity(self.allocator, len);
        for (0..len) |i| {
            try self.need((len - i) * min_tensor_bytes);
            const name = try self.string(64);
            if (name.len == 0 or std.mem.findScalar(u8, name, 0) != null) return error.InvalidTensorName;
            const slot = tensors.getOrPutAssumeCapacity(name);
            if (slot.found_existing) return error.DuplicateTensorName;
            const rank = try self.int(u32);
            if (rank == 0 or rank > tensor.max_rank) return error.InvalidShape;
            const dims = try self.allocator.alloc(u64, rank);
            for (dims) |*dim| dim.* = try self.int(u64);
            const dtype = try tensor.DataType.fromGgml(try self.int(u32));
            const offset = try self.int(u64);
            if (offset % alignment != 0) return error.MisalignedOffset;
            slot.value_ptr.* = .{
                .dims = dims,
                .dtype = dtype,
                .offset = offset,
                .byte_len = try dtype.byteSizeForShape(dims),
            };
        }
        return tensors;
    }

    fn padding(self: *Parser, end: u64) Error!void {
        try self.need(end - self.pos);
        var buffer: [256]u8 = undefined;
        while (self.pos < end) {
            const chunk = buffer[0..@min(buffer.len, end - self.pos)];
            try self.read(chunk);
            if (!std.mem.allEqual(u8, chunk, 0)) return error.InvalidPadding;
        }
    }
};

test {
    _ = @import("gguf_tests.zig");
}
