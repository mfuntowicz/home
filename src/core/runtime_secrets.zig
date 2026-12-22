//! Scoped secret persistence for paired instances. SQLite stores only the
//! `scope:key` reference; values live in a local 0600 file or the environment.
const std = @import("std");
const h = @import("home");

pub const StoredSecret = struct {
    scope: []u8,
    key: []u8,
    value: []u8,
};

pub fn freeSecrets(allocator: std.mem.Allocator, secrets: []StoredSecret) void {
    for (secrets) |entry| {
        allocator.free(entry.scope);
        allocator.free(entry.key);
        allocator.free(entry.value);
    }
    allocator.free(secrets);
}

fn readFileAlloc(io: std.Io, allocator: std.mem.Allocator, path: []const u8, limit: usize) ![]u8 {
    var file = if (std.fs.path.isAbsolute(path))
        try std.Io.Dir.openFileAbsolute(io, path, .{})
    else
        try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var buffer: [4096]u8 = undefined;
    var reader = file.reader(io, &buffer);
    return reader.interface.allocRemaining(allocator, .limited(limit)) catch |err| switch (err) {
        error.OutOfMemory, error.StreamTooLong => err,
        error.ReadFailed => error.ReadFailed,
    };
}

/// Loads existing scoped secrets. A missing file is not an error.
pub fn loadFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) ![]StoredSecret {
    const text = readFileAlloc(io, allocator, path, 64 * 1024) catch |err| switch (err) {
        error.FileNotFound => return allocator.alloc(StoredSecret, 0) catch return error.OutOfMemory,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidConfig,
    };
    defer allocator.free(text);

    var parsed = std.json.parseFromSlice(std.json.Value, allocator, text, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidConfig,
    };
    defer parsed.deinit();
    const object = switch (parsed.value) {
        .object => |map| map,
        else => return error.InvalidConfig,
    };

    var list: std.ArrayList(StoredSecret) = .empty;
    errdefer {
        for (list.items) |entry| {
            allocator.free(entry.scope);
            allocator.free(entry.key);
            allocator.free(entry.value);
        }
        list.deinit(allocator);
    }
    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        const compound = entry.key_ptr.*;
        const separator = std.mem.indexOfScalar(u8, compound, ':') orelse return error.InvalidConfig;
        const scope = compound[0..separator];
        const key = compound[separator + 1 ..];
        if (scope.len == 0 or key.len == 0) return error.InvalidConfig;
        const value = switch (entry.value_ptr.*) {
            .string => |text_value| text_value,
            else => return error.InvalidConfig,
        };
        if (value.len == 0) return error.InvalidConfig;
        const scope_copy = allocator.dupe(u8, scope) catch return error.OutOfMemory;
        errdefer allocator.free(scope_copy);
        const key_copy = allocator.dupe(u8, key) catch return error.OutOfMemory;
        errdefer allocator.free(key_copy);
        const value_copy = allocator.dupe(u8, value) catch return error.OutOfMemory;
        errdefer allocator.free(value_copy);
        list.append(allocator, .{
            .scope = scope_copy,
            .key = key_copy,
            .value = value_copy,
        }) catch return error.OutOfMemory;
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    std.json.Stringify.encodeJsonString(text, .{}, writer) catch return error.OutOfMemory;
}

fn lessSecret(_: void, a: StoredSecret, b: StoredSecret) bool {
    const scope_order = std.mem.order(u8, a.scope, b.scope);
    if (scope_order != .eq) return scope_order == .lt;
    return std.mem.order(u8, a.key, b.key) == .lt;
}

/// Writes all secrets atomically enough for a local credential store, with
/// mode 0600 applied before any bytes are written.
pub fn saveFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    secrets: []const StoredSecret,
) !void {
    const sorted = allocator.dupe(StoredSecret, secrets) catch return error.OutOfMemory;
    defer allocator.free(sorted);
    std.mem.sort(StoredSecret, sorted, {}, lessSecret);

    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();
    const writer = &out.writer;
    writer.writeByte('{') catch return error.OutOfMemory;
    for (sorted, 0..) |entry, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        var compound = std.ArrayList(u8).empty;
        defer compound.deinit(allocator);
        compound.appendSlice(allocator, entry.scope) catch return error.OutOfMemory;
        compound.append(allocator, ':') catch return error.OutOfMemory;
        compound.appendSlice(allocator, entry.key) catch return error.OutOfMemory;
        try writeJsonString(writer, compound.items);
        writer.writeByte(':') catch return error.OutOfMemory;
        try writeJsonString(writer, entry.value);
    }
    writer.writeByte('}') catch return error.OutOfMemory;

    var file = if (std.fs.path.isAbsolute(path))
        std.Io.Dir.createFileAbsolute(io, path, .{}) catch return error.SecretsWriteFailed
    else
        std.Io.Dir.cwd().createFile(io, path, .{}) catch return error.SecretsWriteFailed;
    defer file.close(io);
    file.setPermissions(io, .fromMode(0o600)) catch return error.SecretsWriteFailed;
    file.writeStreamingAll(io, out.written()) catch return error.SecretsWriteFailed;
    file.sync(io) catch return error.SecretsWriteFailed;
}
