//! Immutable LFM3-Omni packed weights. The directory is rebuilt from the GGUF
//! on both paths; no dimensions, indices or offsets are trusted from disk.
const std = @import("std");
const gguf = @import("../gguf.zig");
const omni = @import("../lfm3_omni_config.zig");
const quant = @import("../quant.zig");
const tensor = @import("../tensor.zig");
const model = @import("model.zig");
const pack = @import("pack.zig").pack;
const Sha256 = std.crypto.hash.sha2.Sha256;
const allocator = std.heap.page_allocator;

// A portable segment boundary for both the packing host and Linux arm64
// targets with 4, 16 or 64 KiB pages. The directory occupies one such page.
const page = 64 * 1024;
const max_segment = 256 * 1024 * 1024;
const max_segments = 8;
const max_payload = 1536 * 1024 * 1024;
const magic = "LFM3HMX2";

pub const Binding = extern struct {
    segment: u32,
    offset: u32,
    id: u32,
};

// GGUF loading requires little endian. Fixed-width fields, including GGML's
// u32 dtype, give this directory the same representation on both machines.
const Header = extern struct {
    signature: [8]u8,
    source_digest: [32]u8,
    payload_digest: [32]u8,
    entry_count: u32,
    segment_count: u32,
    sizes: [max_segments]u32,
};

const Entry = extern struct {
    source_offset: u64,
    source_len: u32,
    dtype: tensor.DataType,
    m: u32,
    k: u32,
    bytes: u32,
    binding: Binding,

    fn less(_: void, a: Entry, b: Entry) bool {
        return a.source_offset < b.source_offset;
    }

    fn compare(offset: usize, entry: Entry) std.math.Order {
        return std.math.order(offset, entry.source_offset);
    }

    fn packInto(self: *const Entry, original: []const u8, dst: []u8) quant.Error!void {
        const start: usize = @intCast(self.source_offset);
        const src = original[start..][0..self.source_len];
        try pack(model.byId(self.binding.id).?, self.dtype, src, dst);
    }
};

const max_entries = (page - @sizeOf(Header)) / @sizeOf(Entry);

// Expand just the actual layer operators, not every possible block field at
// every index. GGUF directory entries outside this allowlist (e.g. vision)
// do not become Hexagon bindings even when they have a familiar shape.
const recipes = blk: {
    @setEvalBranchQuota(500_000);
    var pairs: [max_entries]struct { []const u8, omni.Tensor } = undefined;
    var count: usize = 0;
    for (.{ omni.Text, omni.Audio, omni.Depth, omni.Codec }) |graph| {
        const prefix = if (@hasDecl(graph, "prefix")) graph.prefix else "";
        for (@typeInfo(@TypeOf(graph.weights)).@"struct".field_names) |key| {
            if (graph == omni.Depth and std.mem.eql(u8, key, "out_embd")) continue;
            const item = @field(graph.weights, key);
            const recipe = if (@TypeOf(item) == omni.Affine) item.weight else item;
            if (recipe.storage == .fixed) continue;
            pairs[count] = .{ prefix ++ recipe.name, recipe };
            count += 1;
        }
        for (graph.layers, 0..) |op, index| {
            const base = prefix ++ graph.block_prefix ++ std.fmt.comptimePrint("{d}.", .{index});
            for (@typeInfo(@TypeOf(graph.block)).@"struct".field_names) |key| {
                const recipe = @field(graph.block, key);
                if (recipe.storage == .fixed) continue;
                if (std.mem.startsWith(u8, key, "attn_")) {
                    if (op == .conv) continue;
                } else if (!std.mem.startsWith(u8, key, "ffn_")) {
                    if (op != .conv) continue;
                }
                pairs[count] = .{ base ++ recipe.name, recipe };
                count += 1;
            }
        }
    }
    break :blk std.StaticStringMap(omni.Tensor).initComptime(pairs[0..count]);
};

const Directory = extern struct {
    header: Header,
    entries: [max_entries]Entry,
    padding: [(page - @sizeOf(Header)) % @sizeOf(Entry)]u8,

    fn create(file: *const gguf.Model) !*Directory {
        const self = try allocator.create(Directory);
        errdefer allocator.destroy(self);
        @memset(std.mem.asBytes(self), 0);
        self.header.signature = magic.*;
        const preset = if (file.metadata("general.file_type") != null) try omni.validateHeader(file, &.{}) else null;
        for (0..file.tensorCount()) |i| {
            const view = file.tensorAt(i).?;
            const recipe = recipes.get(view.name) orelse continue;
            if (!std.mem.eql(u64, recipe.dims, view.dims)) return error.TensorMismatch;
            if (preset) |dtype| {
                if (view.dtype != recipe.dtype(dtype)) return error.TensorMismatch;
            } else if (view.dtype != recipe.dtype(.F32) and view.dtype != recipe.dtype(.Q4_0) and view.dtype != recipe.dtype(.Q8_0)) {
                return error.TensorMismatch;
            }
            const p = model.find(@intCast(recipe.dims[1]), @intCast(recipe.dims[0])) orelse return error.UnsupportedShape;
            // Depth's tied head is a stack of independent [vocab, width]
            // matrices. The graph submits a byte slice for just one book.
            const books = if (recipe.dims.len == 3) recipe.dims[2] else 1;
            const stride = try view.dtype.byteSizeForShape(recipe.dims[0..2]);
            if (view.byte_len != stride * books) return error.TensorMismatch;
            for (0..@as(usize, @intCast(books))) |book| {
                if (self.header.entry_count == max_entries) return error.LimitExceeded;
                self.entries[self.header.entry_count] = .{
                    .source_offset = view.offset + book * stride,
                    .source_len = @intCast(stride),
                    .dtype = view.dtype,
                    .m = @intCast(p.m),
                    .k = @intCast(p.k),
                    .bytes = @intCast(p.bytes),
                    .binding = .{ .id = p.id, .segment = 0, .offset = 0 },
                };
                self.header.entry_count += 1;
            }
        }
        if (self.header.entry_count == 0) return error.NoProjections;

        // Physical source order gives a sequential pack pass and a searchable
        // index without relying on GGUF directory order or process addresses.
        const entries = self.entries[0..self.header.entry_count];
        std.mem.sortUnstable(Entry, entries, {}, Entry.less);
        var segment: u32 = 0;
        var end: u32 = 0;
        for (entries) |*entry| {
            if (entry.bytes > max_segment) return error.LimitExceeded;
            var start = std.mem.alignForward(u32, end, 128);
            if (start + entry.bytes > max_segment) {
                self.header.sizes[segment] = std.mem.alignForward(u32, end, page);
                segment += 1;
                if (segment == max_segments) return error.LimitExceeded;
                start = 0;
            }
            entry.binding.segment = segment;
            entry.binding.offset = start;
            end = start + entry.bytes;
        }
        self.header.sizes[segment] = std.mem.alignForward(u32, end, page);
        self.header.segment_count = segment + 1;
        if (self.payloadSize() > max_payload) return error.LimitExceeded;
        return self;
    }

    fn segmentEntries(self: *const Directory, index: usize) []const Entry {
        const entries = self.entries[0..self.header.entry_count];
        var first: usize = 0;
        while (first < entries.len and entries[first].binding.segment < index) first += 1;
        var end = first;
        while (end < entries.len and entries[end].binding.segment == index) end += 1;
        return entries[first..end];
    }

    fn payloadSize(self: *const Directory) usize {
        var total: usize = 0;
        for (self.header.sizes) |size| total += size;
        return total;
    }
};

comptime {
    if (@sizeOf(Entry) != 40 or @sizeOf(Directory) != page) @compileError("invalid HMX directory layout");
}

const zeros: [page]u8 = @splat(0);

const Payload = struct {
    io: std.Io,
    output: std.Io.File,
    hash: Sha256 = Sha256.init(.{}),
    pos: usize = 0,

    fn append(self: *Payload, bytes: []const u8) !void {
        if (bytes.len == 0) return;
        try self.output.writePositionalAll(self.io, bytes, page + self.pos);
        self.hash.update(bytes);
        self.pos += bytes.len;
    }
};

/// Publish only a complete image, without replacing an existing path, even
/// when two packers race. The immutable input remains mapped throughout.
pub fn write(io: std.Io, file: *const gguf.Model, path: []const u8) !void {
    if (std.mem.findScalar(u8, path, 0) != null) return error.BadPathName;
    const cwd = std.Io.Dir.cwd();
    // Avoid packing a whole model to discover an existing destination. The
    // final atomic link, not this early exit, enforces exclusive creation.
    if (cwd.access(io, path, .{ .follow_symlinks = false })) |_| {
        return error.PathAlreadyExists;
    } else |err| if (err != error.FileNotFound) return err;
    var temp = try cwd.createFileAtomic(io, path, .{ .permissions = .fromMode(0o444) });
    defer temp.deinit(io);
    const dir = try Directory.create(file);
    defer allocator.destroy(dir);
    Sha256.hash(file.mapping, &dir.header.source_digest, .{});

    // Reuse one buffer, sized for the largest individual projection, rather
    // than materializing an entire packed model or a 256 MiB segment.
    const entries = dir.entries[0..dir.header.entry_count];
    var largest: usize = 0;
    for (entries) |entry| largest = @max(largest, entry.bytes);
    const scratch = try allocator.alloc(u8, largest);
    defer allocator.free(scratch);
    var payload: Payload = .{ .io = io, .output = temp.file };
    for (dir.header.sizes[0..dir.header.segment_count], 0..) |size, segment| {
        const base = payload.pos;
        for (dir.segmentEntries(segment)) |*entry| {
            const dst = scratch[0..entry.bytes];
            try entry.packInto(file.mapping, dst);
            try payload.append(zeros[0 .. base + entry.binding.offset - payload.pos]);
            try payload.append(dst);
        }
        try payload.append(zeros[0 .. base + size - payload.pos]);
    }
    dir.header.payload_digest = payload.hash.finalResult();
    try temp.file.writePositionalAll(io, std.mem.asBytes(dir), 0);
    try temp.file.sync(io);
    try temp.link(io);
}

/// Owns the graph directory and, only for an offline pack, a verified mapping.
/// The borrowed GGUF must remain live and immutable until deinit.
pub const Image = struct {
    original: []const u8,
    mapping: ?[]align(std.heap.page_size_min) const u8 = null,
    directory: *const Directory,

    pub fn fromModel(file: *const gguf.Model) !Image {
        return .{ .original = file.mapping, .directory = try Directory.create(file) };
    }

    pub fn open(io: std.Io, file: *const gguf.Model, path: []const u8) !Image {
        if (std.mem.findScalar(u8, path, 0) != null) return error.BadPathName;
        const input = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only, .follow_symlinks = false });
        defer input.close(io);
        const before = try input.stat(io);
        if (before.kind != .file) return error.NotRegularFile;
        const dir = try Directory.create(file);
        errdefer allocator.destroy(dir);
        const size = page + dir.payloadSize();
        if (before.size != size) return error.FileMismatch;
        const mapping = try std.posix.mmap(null, size, .{ .READ = true }, .{ .TYPE = .PRIVATE }, input.handle, 0);
        errdefer std.posix.munmap(mapping);
        // V1 has the same size but incompatible tiles. Reject it before
        // hashing the entire GGUF and payload.
        if (!std.mem.startsWith(u8, mapping, magic)) return error.FileMismatch;
        Sha256.hash(file.mapping, &dir.header.source_digest, .{});
        Sha256.hash(mapping[page..], &dir.header.payload_digest, .{});
        if (!std.mem.eql(u8, std.mem.asBytes(dir), mapping[0..page])) return error.FileMismatch;
        const after = try input.stat(io);
        if (before.size != after.size or before.mtime.toNanoseconds() != after.mtime.toNanoseconds() or
            before.ctime.toNanoseconds() != after.ctime.toNanoseconds()) return error.FileChanged;

        return .{ .original = file.mapping, .mapping = mapping, .directory = dir };
    }

    pub fn deinit(self: *Image) void {
        if (self.mapping) |mapping| std.posix.munmap(mapping);
        allocator.destroy(self.directory);
        self.* = undefined;
    }

    pub fn source(self: *const Image) []const u8 {
        return self.original;
    }

    pub fn sizes(self: *const Image) []const u32 {
        const header = &self.directory.header;
        return header.sizes[0..header.segment_count];
    }

    fn overlaps(a: []const u8, b: []const u8) bool {
        const x = @intFromPtr(a.ptr);
        const y = @intFromPtr(b.ptr);
        return if (x <= y) y - x < a.len else x - y < b.len;
    }

    /// Stage one complete segment at registration, directly into its final
    /// buffer. Check the full destination, including padding, before writing.
    pub fn stage(self: *const Image, index: usize, dst: []u8) quant.Error!void {
        const lengths = self.sizes();
        if (index >= lengths.len or dst.len != lengths[index]) return error.InvalidShape;
        if (overlaps(dst, self.original) or overlaps(dst, std.mem.asBytes(self.directory))) return error.AliasedOutput;
        if (self.mapping) |mapping| {
            if (overlaps(dst, mapping)) return error.AliasedOutput;
            var start: usize = page;
            for (lengths[0..index]) |len| start += len;
            @memcpy(dst, mapping[start..][0..dst.len]);
            return;
        }

        var end: usize = 0;
        for (self.directory.segmentEntries(index)) |*entry| {
            const start = entry.binding.offset;
            @memset(dst[end..start], 0);
            end = start + entry.bytes;
            try entry.packInto(self.original, dst[start..end]);
        }
        @memset(dst[end..], 0);
    }

    pub fn lookup(self: *const Image, src: []const u8) ?Binding {
        const offset = @intFromPtr(src.ptr) -% @intFromPtr(self.original.ptr);
        if (offset >= self.original.len) return null;
        const entries = self.directory.entries[0..self.directory.header.entry_count];
        const i = std.sort.binarySearch(Entry, entries, offset, Entry.compare) orelse return null;
        if (src.len != entries[i].source_len) return null;
        return entries[i].binding;
    }
};
