const std = @import("std");
const h = @import("home");
const release_registry = @import("registry");
const fixture_registry = @import("fixture_registry");

fn expectSortedIds(ids: []const []const u8) !void {
    var index: usize = 1;
    while (index < ids.len) : (index += 1) {
        try std.testing.expect(std.mem.order(u8, ids[index - 1], ids[index]) == .lt);
    }
}

test "generated registries expose sorted ids matching manifests" {
    const registries = &[_]struct {
        ids: []const []const u8,
        manifests: []const h.Manifest,
        count: usize,
    }{
        .{ .ids = &release_registry.ids, .manifests = &release_registry.manifests, .count = release_registry.count },
        .{ .ids = &fixture_registry.ids, .manifests = &fixture_registry.manifests, .count = fixture_registry.count },
    };
    for (registries) |registry| {
        try std.testing.expectEqual(registry.count, registry.ids.len);
        try std.testing.expectEqual(registry.count, registry.manifests.len);
        try expectSortedIds(registry.ids);
        for (registry.ids, registry.manifests) |id, manifest| {
            try std.testing.expectEqualStrings(id, manifest.id);
            for (manifest.capabilities) |kind| {
                try h.ensureCanonical(h.descriptor(kind));
            }
        }
    }
}

test "test registry contains the sample fixture and release registry stays separate" {
    var found_sample = false;
    for (fixture_registry.ids, 0..) |id, index| {
        if (std.mem.eql(u8, id, "sample")) {
            found_sample = true;
            try std.testing.expectEqualStrings("Sample Fixture Device", fixture_registry.manifests[index].name);
            try std.testing.expectEqual(h.Link.local_poll, fixture_registry.manifests[index].link);
        }
    }
    try std.testing.expect(found_sample);
    for (release_registry.ids) |id| {
        try std.testing.expect(!std.mem.eql(u8, id, "sample"));
    }
    try std.testing.expect(fixture_registry.membership_fingerprint.len == 16);
}
