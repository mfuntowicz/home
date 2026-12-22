const std = @import("std");
const h = @import("home");
const faults_mod = @import("faults.zig");

pub const Entry = struct {
    scope: []const u8,
    key: []const u8,
    value: []const u8,
};

/// Scoped secret store. A secret is only returned when both the scope and key
/// match, enforcing the "scoped credential reference" contract. Unknown or
/// cross-scope references fail closed with `Unauthorized`.
pub const KeyedSecrets = struct {
    allocator: std.mem.Allocator,
    faults: ?*faults_mod.FaultInjector = null,
    entries: std.ArrayList(Entry) = .empty,

    pub fn init(allocator: std.mem.Allocator, faults: ?*faults_mod.FaultInjector) KeyedSecrets {
        return .{ .allocator = allocator, .faults = faults };
    }

    pub fn deinit(self: *KeyedSecrets) void {
        for (self.entries.items) |entry| {
            self.allocator.free(entry.scope);
            self.allocator.free(entry.key);
            self.allocator.free(entry.value);
        }
        self.entries.deinit(self.allocator);
    }

    pub fn put(self: *KeyedSecrets, scope: []const u8, key: []const u8, value: []const u8) !void {
        try self.entries.append(self.allocator, .{
            .scope = try self.allocator.dupe(u8, scope),
            .key = try self.allocator.dupe(u8, key),
            .value = try self.allocator.dupe(u8, value),
        });
    }

    pub fn asSecrets(self: *KeyedSecrets) h.Secrets {
        return .{ .ptr = self, .get_fn = get };
    }

    fn get(ptr: *anyopaque, reference: h.SecretRef) h.DriverError![]const u8 {
        const self: *KeyedSecrets = @ptrCast(@alignCast(ptr));
        if (self.faults) |faults| try faults.check(.secret_get, reference.key);
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.scope, reference.scope) and std.mem.eql(u8, entry.key, reference.key)) {
                return entry.value;
            }
        }
        return error.Unauthorized;
    }

    /// Fills `out` with the stored values for logger redaction testing.
    pub fn collectValues(self: *const KeyedSecrets, out: [][]const u8) usize {
        var count: usize = 0;
        for (self.entries.items) |entry| {
            if (count == out.len) break;
            out[count] = entry.value;
            count += 1;
        }
        return count;
    }
};

test "keyed secrets enforce scope and fail closed" {
    const alloc = std.testing.allocator;
    var secrets = KeyedSecrets.init(alloc, null);
    defer secrets.deinit();
    try secrets.put("sample", "token", "s3cr3t-value");

    var handle = secrets.asSecrets();
    try std.testing.expectEqualStrings("s3cr3t-value", try handle.get(.{ .scope = "sample", .key = "token" }));
    // Wrong scope is denied even with the right key.
    try std.testing.expectError(error.Unauthorized, handle.get(.{ .scope = "other", .key = "token" }));
    // Missing key is denied.
    try std.testing.expectError(error.Unauthorized, handle.get(.{ .scope = "sample", .key = "missing" }));

    var values: [1][]const u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), secrets.collectValues(&values));
    try std.testing.expectEqualStrings("s3cr3t-value", values[0]);
}
