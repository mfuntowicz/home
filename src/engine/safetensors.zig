//! Little-endian F32 safetensors. Only the directory is decoded; payloads are
//! borrowed, including when the file or its data section is unaligned.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const Tensor = struct {
    shape: []const usize,
    start: usize,
    end: usize,
};
const Tensors = std.array_hash_map.String(Tensor);

/// The allocator and immutable input must outlive the file and all its views.
pub const File = struct {
    arena: std.heap.ArenaAllocator,
    tensors: Tensors,
    payload: []const u8,

    pub fn parse(allocator: Allocator, bytes: []const u8) !File {
        if (@import("builtin").cpu.arch.endian() != .little) return error.UnsupportedEndian;
        if (bytes.len < 8) return error.InvalidSafetensors;
        const len = std.mem.readInt(u64, bytes[0..8], .little);
        if (len == 0 or len > 100_000_000 or len > bytes.len - 8) return error.InvalidSafetensors;
        const base = 8 + @as(usize, @intCast(len));
        const header = bytes[8..base];
        if (header[0] != '{') return error.InvalidSafetensors;

        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        var parser: Parser = .{
            .scanner = std.json.Scanner.initCompleteInput(allocator, header),
            .arena = arena.allocator(),
        };
        defer parser.scanner.deinit();
        const tensors = parser.directory(allocator, bytes.len - base) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.SyntaxError, error.UnexpectedEndOfInput, error.BufferUnderrun, error.ValueTooLong, error.InvalidCharacter, error.Overflow, error.InvalidSafetensors => return error.InvalidSafetensors,
        };
        return .{ .arena = arena, .tensors = tensors, .payload = bytes[base..] };
    }

    pub fn deinit(self: *File) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn floats(self: *const File, name: []const u8, shape: []const usize) ![]align(1) const f32 {
        const tensor = self.tensors.get(name) orelse return error.MissingTensor;
        if (!std.mem.eql(usize, tensor.shape, shape)) return error.TensorMismatch;
        return std.mem.bytesAsSlice(f32, self.payload[tensor.start..tensor.end]);
    }
};

/// Owns the index and its backing read-only private mapping. Publish a new
/// file to replace weights; never mutate or truncate a live mapped inode.
pub const Mapped = struct {
    mapping: []align(std.heap.page_size_min) const u8,
    file: File,

    pub fn init(allocator: Allocator, io: Io, dir: Io.Dir, name: []const u8, expected_size: u64, digest: [32]u8) !Mapped {
        // O_NOFOLLOW protects the final component; accept only a leaf name.
        if (std.mem.findAny(u8, name, "/\x00") != null) return error.BadPathName;
        const input = try dir.openFile(io, name, .{ .mode = .read_only, .follow_symlinks = false });
        defer input.close(io);
        const before = try input.stat(io);
        if (before.kind != .file) return error.NotRegularFile;
        if (before.size != expected_size) return error.FileMismatch;
        const size = std.math.cast(usize, before.size) orelse return error.FileTooBig;
        const mapping: []align(std.heap.page_size_min) const u8 = if (size == 0)
            &.{}
        else
            try std.posix.mmap(null, size, .{ .READ = true }, .{ .TYPE = .PRIVATE }, input.handle, 0);
        errdefer if (size != 0) std.posix.munmap(mapping);

        var actual: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(mapping, &actual, .{});
        if (!std.mem.eql(u8, &actual, &digest)) return error.FileMismatch;
        const after = try input.stat(io);
        if (before.size != after.size or before.mtime.toNanoseconds() != after.mtime.toNanoseconds() or
            before.ctime.toNanoseconds() != after.ctime.toNanoseconds()) return error.FileChanged;
        return .{ .mapping = mapping, .file = try File.parse(allocator, mapping) };
    }

    pub fn deinit(self: *Mapped) void {
        self.file.deinit();
        std.posix.munmap(self.mapping);
        self.* = undefined;
    }
};

const OffsetOrder = struct {
    tensors: []const Tensor,

    pub fn lessThan(self: OffsetOrder, a: usize, b: usize) bool {
        const x = self.tensors[a];
        const y = self.tensors[b];
        // Empty tensors precede nonempty ones at the same boundary.
        return x.start < y.start or (x.start == y.start and x.end < y.end);
    }
};

// Read only the fixed-depth schema. In particular, do not build a generic
// JSON tree or coerce strings and integral floats into sizes or offsets.
const Parser = struct {
    scanner: std.json.Scanner,
    arena: Allocator,

    fn directory(self: *Parser, scratch: Allocator, payload_len: usize) !Tensors {
        if (try self.scanner.next() != .object_begin) return error.InvalidSafetensors;
        var tensors: Tensors = .empty;
        var has_metadata = false;
        var ordered = true;
        var previous_end: usize = 0;
        while (try self.stringOrEnd()) |name| {
            if (std.mem.eql(u8, name, "__metadata__")) {
                if (has_metadata) return error.InvalidSafetensors;
                has_metadata = true;
                try self.metadata(scratch);
                continue;
            }
            if (tensors.count() == 65_536) return error.InvalidSafetensors;
            const slot = try tensors.getOrPut(self.arena, name);
            if (slot.found_existing) return error.InvalidSafetensors;
            const tensor = try self.descriptor();
            if (tensor.start < previous_end) ordered = false;
            previous_end = tensor.end;
            slot.value_ptr.* = tensor;
        }
        if (!std.mem.allEqual(u8, self.scanner.input[self.scanner.cursor..], ' ')) return error.InvalidSafetensors;

        if (!ordered) tensors.sortUnstable(OffsetOrder{ .tensors = tensors.values() });
        var cursor: usize = 0;
        for (tensors.values()) |tensor| {
            if (tensor.start != cursor) return error.InvalidSafetensors;
            cursor = tensor.end;
        }
        if (cursor != payload_len) return error.InvalidSafetensors;
        return tensors;
    }

    fn metadata(self: *Parser, scratch: Allocator) !void {
        if (try self.scanner.next() != .object_begin) return error.InvalidSafetensors;
        var keys: std.array_hash_map.String(void) = .empty;
        defer keys.deinit(scratch);
        while (try self.stringOrEnd()) |key| {
            if (keys.count() == 16_384 or (try keys.getOrPut(scratch, key)).found_existing) return error.InvalidSafetensors;
            if (try self.scanner.peekNextTokenType() != .string) return error.InvalidSafetensors;
            try self.scanner.skipValue();
        }
    }

    fn descriptor(self: *Parser) !Tensor {
        if (try self.scanner.next() != .object_begin) return error.InvalidSafetensors;
        var has_dtype = false;
        var dims: [64]usize = undefined;
        var shape: ?[]const usize = null;
        var offsets: [2]usize = undefined;
        var has_offsets = false;
        while (try self.stringOrEnd()) |key| {
            if (std.mem.eql(u8, key, "dtype") and !has_dtype) {
                const dtype = try self.stringOrEnd() orelse return error.InvalidSafetensors;
                if (!std.mem.eql(u8, dtype, "F32")) return error.InvalidSafetensors;
                has_dtype = true;
            } else if (std.mem.eql(u8, key, "shape") and shape == null) {
                shape = try self.integers(&dims);
            } else if (std.mem.eql(u8, key, "data_offsets") and !has_offsets) {
                if ((try self.integers(&offsets)).len != 2) return error.InvalidSafetensors;
                has_offsets = true;
            } else return error.InvalidSafetensors;
        }
        const dimensions = shape orelse return error.InvalidSafetensors;
        if (!has_dtype or !has_offsets) return error.InvalidSafetensors;
        var size: usize = @sizeOf(f32);
        for (dimensions) |dim| size = try std.math.mul(usize, size, dim);
        if (offsets[1] < offsets[0] or offsets[1] - offsets[0] != size) return error.InvalidSafetensors;
        return .{ .shape = try self.arena.dupe(usize, dimensions), .start = offsets[0], .end = offsets[1] };
    }

    fn integers(self: *Parser, storage: []usize) ![]const usize {
        if (try self.scanner.next() != .array_begin) return error.InvalidSafetensors;
        var count: usize = 0;
        while (true) {
            const token = try self.scanner.next();
            if (token == .array_end) return storage[0..count];
            if (token != .number or count == storage.len) return error.InvalidSafetensors;
            storage[count] = try std.fmt.parseUnsigned(usize, token.number, 10);
            count += 1;
        }
    }

    fn stringOrEnd(self: *Parser) !?[]const u8 {
        const limit = 65_535;
        const text: []const u8 = switch (try self.scanner.nextAllocMax(self.arena, .alloc_if_needed, limit)) {
            inline .string, .allocated_string => |s| s,
            .object_end => return null,
            else => return error.InvalidSafetensors,
        };
        // nextAllocMax only enforces the limit for escaped strings it copies.
        if (text.len > limit) return error.InvalidSafetensors;
        return text;
    }
};
