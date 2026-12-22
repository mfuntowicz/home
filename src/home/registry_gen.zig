const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Entry = struct {
    id: []const u8,
};

pub const Diagnostic = struct {
    integration: []const u8,
    field: []const u8,
    detail: []const u8,

    pub fn deinit(self: Diagnostic, allocator: Allocator) void {
        allocator.free(self.integration);
        allocator.free(self.field);
        allocator.free(self.detail);
    }

    pub fn format(self: Diagnostic, allocator: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(
            allocator,
            "integration '{s}': field '{s}': {s}",
            .{ self.integration, self.field, self.detail },
        );
    }
};

pub const Listing = struct {
    entries: []Entry,
    membership_fingerprint: []const u8,

    pub fn deinit(self: Listing, allocator: Allocator) void {
        for (self.entries) |entry| allocator.free(entry.id);
        allocator.free(self.entries);
        allocator.free(self.membership_fingerprint);
    }
};

pub const Outcome = union(enum) {
    ok: Listing,
    failed: Diagnostic,

    pub fn deinit(self: Outcome, allocator: Allocator) void {
        switch (self) {
            .ok => |listing| listing.deinit(allocator),
            .failed => |diagnostic| diagnostic.deinit(allocator),
        }
    }
};

const MembershipRecord = struct {
    name: []const u8,
    kind: Io.File.Kind,
    has_root: bool,
};

const ScanState = struct {
    allocator: Allocator,
    io: Io,
    canonical_source_root: []const u8,
    canonical_source_root_with_sentinel: []u8,
    entries: std.ArrayList(Entry),
    membership: std.ArrayList(MembershipRecord),
    seen_ids: std.StringHashMapUnmanaged(void),
    failure: ?Diagnostic,

    fn init(allocator: Allocator, canonical_source_root: [:0]u8) ScanState {
        return .{
            .allocator = allocator,
            .io = undefined,
            .canonical_source_root = canonical_source_root,
            .canonical_source_root_with_sentinel = canonical_source_root[0 .. canonical_source_root.len + 1],
            .entries = .empty,
            .membership = .empty,
            .seen_ids = .empty,
            .failure = null,
        };
    }

    fn fail(self: *ScanState, integration: []const u8, field: []const u8, detail: []const u8) !void {
        if (self.failure == null) {
            self.failure = .{
                .integration = try self.allocator.dupe(u8, integration),
                .field = try self.allocator.dupe(u8, field),
                .detail = try self.allocator.dupe(u8, detail),
            };
        }
    }

    fn addMembership(self: *ScanState, name: []const u8, kind: Io.File.Kind, has_root: bool) Allocator.Error!void {
        const record = MembershipRecord{
            .name = try self.allocator.dupe(u8, name),
            .kind = kind,
            .has_root = has_root,
        };
        try self.membership.append(self.allocator, record);
    }

    fn addEntry(self: *ScanState, id: []const u8) Allocator.Error!void {
        const owned = try self.allocator.dupe(u8, id);
        errdefer self.allocator.free(owned);
        const gop = try self.seen_ids.getOrPut(self.allocator, owned);
        if (gop.found_existing) {
            try self.fail(id, "id", "integration identifier is declared more than once");
            self.allocator.free(owned);
            return;
        }
        gop.value_ptr.* = {};
        try self.entries.append(self.allocator, .{ .id = owned });
    }

    fn deinit(self: *ScanState) void {
        for (self.entries.items) |entry| self.allocator.free(entry.id);
        self.entries.deinit(self.allocator);
        self.seen_ids.deinit(self.allocator);
        for (self.membership.items) |record| self.allocator.free(record.name);
        self.membership.deinit(self.allocator);
        if (self.failure) |failure| {
            self.allocator.free(failure.integration);
            self.allocator.free(failure.field);
            self.allocator.free(failure.detail);
            self.failure = null;
        }
        self.allocator.free(self.canonical_source_root_with_sentinel);
    }

    fn isWithinSourceTree(self: *ScanState, resolved_path: []const u8) bool {
        const root = self.canonical_source_root;
        if (root.len == 1 and root[0] == std.fs.path.sep) return resolved_path.len > 0 and resolved_path[0] == std.fs.path.sep;
        if (resolved_path.len < root.len) return false;
        if (!std.mem.startsWith(u8, resolved_path, root)) return false;
        if (resolved_path.len == root.len) return true;
        return resolved_path[root.len] == std.fs.path.sep;
    }

    fn resolvePath(self: *ScanState, dir: Io.Dir, name: []const u8) ![:0]u8 {
        return dir.realPathFileAlloc(self.io, name, self.allocator);
    }

    fn resolveNameAgainstRoot(self: *ScanState, name: []const u8) ![:0]u8 {
        return Io.Dir.cwd().realPathFileAlloc(self.io, name, self.allocator);
    }

    fn scanRoot(self: *ScanState, integrations_dir: []const u8) !void {
        if (self.failure != null) return;
        const canonical_integrations = self.resolveNameAgainstRoot(integrations_dir) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer self.allocator.free(canonical_integrations[0 .. canonical_integrations.len + 1]);
        if (!self.isWithinSourceTree(canonical_integrations)) {
            return self.fail(
                std.fs.path.basename(integrations_dir),
                "integrations directory",
                "integration directory is outside the source tree",
            );
        }

        var dir = Io.Dir.openDirAbsolute(self.io, canonical_integrations, .{ .iterate = true }) catch |err| {
            if (err == error.FileNotFound) return;
            return err;
        };
        defer dir.close(self.io);

        var iterator = dir.iterate();
        while (try iterator.next(self.io)) |child| {
            const name = try self.allocator.dupe(u8, child.name);
            defer self.allocator.free(name);
            const stat = try dir.statFile(self.io, name, .{ .follow_symlinks = false });

            var is_integration_dir = stat.kind == .directory;
            if (stat.kind == .sym_link) {
                const resolved = self.resolvePath(dir, name) catch |err| switch (err) {
                    error.FileNotFound => return self.fail(name, "symlink", "symlink target does not exist"),
                    else => return err,
                };
                defer self.allocator.free(resolved);
                if (!self.isWithinSourceTree(resolved)) {
                    return self.fail(name, "symlink", "symlink resolves outside the source tree");
                }
                const target_stat = try dir.statFile(self.io, name, .{ .follow_symlinks = true });
                is_integration_dir = target_stat.kind == .directory;
            }

            const has_root = if (is_integration_dir)
                try self.hasRootFile(dir, name, stat.kind)
            else
                false;
            try self.addMembership(name, stat.kind, has_root);
            if (!is_integration_dir) continue;

            if (self.failure != null) return;
            try self.inspectIntegrationDir(dir, name);
        }
    }

    fn hasRootFile(self: *ScanState, integrations_dir: Io.Dir, name: []const u8, kind: Io.File.Kind) !bool {
        if (kind != .directory and kind != .sym_link) return false;
        var child = integrations_dir.openDir(self.io, name, .{ .access_sub_paths = true }) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        defer child.close(self.io);
        const root_stat = child.statFile(self.io, "root.zig", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        return root_stat.kind == .file or root_stat.kind == .sym_link;
    }


    fn inspectIntegrationDir(self: *ScanState, integrations_dir: Io.Dir, name: []const u8) !void {
        var child = integrations_dir.openDir(self.io, name, .{ .access_sub_paths = true }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer child.close(self.io);

        const root_stat = child.statFile(self.io, "root.zig", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };

        if (!isValidIntegrationName(name)) {
            return self.fail(name, "directory name", "directory name must match [a-z][a-z0-9_]*");
        }

        if (root_stat.kind == .sym_link) {
            const resolved = self.resolvePath(child, "root.zig") catch |err| switch (err) {
                error.FileNotFound => return self.fail(name, "root.zig", "symlink target does not exist"),
                else => return err,
            };
            defer self.allocator.free(resolved);
            if (!self.isWithinSourceTree(resolved)) {
                return self.fail(name, "root.zig", "symlink resolves outside the source tree");
            }
            const target_stat = try child.statFile(self.io, "root.zig", .{ .follow_symlinks = true });
            if (target_stat.kind != .file) {
                return self.fail(name, "root.zig", "root.zig must resolve to a regular file inside the source tree");
            }
        } else if (root_stat.kind != .file) {
            return self.fail(name, "root.zig", "root.zig must be a regular file");
        }

        try self.addEntry(name);
    }

    fn finish(self: *ScanState) !Outcome {
        if (self.failure) |failure| {
            self.failure = null;
            return .{ .failed = failure };
        }
        sortEntries(self.entries.items);
        sortMembership(self.membership.items);
        const entries = try self.allocator.alloc(Entry, self.entries.items.len);
        @memcpy(entries, self.entries.items);
        for (entries) |*entry| entry.id = try self.allocator.dupe(u8, entry.id);
        const fingerprint = try fingerprintMembership(self.allocator, self.membership.items);
        return .{ .ok = .{
            .entries = entries,
            .membership_fingerprint = fingerprint,
        } };
    }
};

pub fn isValidIntegrationName(name: []const u8) bool {
    if (name.len == 0) return false;
    if (!isLowerAlpha(name[0])) return false;
    for (name[1..]) |character| {
        if (!isLowerAlpha(character) and !isDigit(character) and character != '_') return false;
    }
    return true;
}

pub fn scanRoots(
    allocator: Allocator,
    io: Io,
    source_root: []const u8,
    integrations_dirs: []const []const u8,
) anyerror!Outcome {
    const canonical_source_root = try Io.Dir.cwd().realPathFileAlloc(io, source_root, allocator);
    var state = ScanState.init(allocator, canonical_source_root);
    state.io = io;
    errdefer state.deinit();

    for (integrations_dirs) |integrations_dir| {
        try state.scanRoot(integrations_dir);
        if (state.failure != null) break;
    }
    if (state.failure) |failure| {
        const diagnostic = Diagnostic{
            .integration = failure.integration,
            .field = failure.field,
            .detail = failure.detail,
        };
        state.failure = null;
        state.deinit();
        return .{ .failed = diagnostic };
    }
    const outcome = try state.finish();
    state.deinit();
    return outcome;
}

pub fn renderRegistry(
    allocator: Allocator,
    listing: Listing,
) (std.mem.Allocator.Error || std.Io.Writer.Error)![]u8 {
    var allocating = std.Io.Writer.Allocating.init(allocator);
    errdefer allocating.deinit();
    const w = &allocating.writer;

    try w.writeAll("//! Generated by build.zig. Do not edit.\n");
    try w.writeAll("const std = @import(\"std\");\n");
    try w.writeAll("const h = @import(\"home\");\n");
    for (listing.entries) |entry| {
        const identifier = try integrationIdentifier(allocator, entry.id);
        defer allocator.free(identifier);
        try w.print("const {s} = @import(\"{s}\");\n", .{ identifier, identifier });
    }
    for (listing.entries) |entry| {
        const identifier = try integrationIdentifier(allocator, entry.id);
        defer allocator.free(identifier);
        try w.print("comptime {{ h.validate.integration(\"{s}\", {s}); }}\n", .{ entry.id, identifier });
    }

    try w.print("pub const membership_fingerprint: []const u8 = \"{s}\";\n", .{listing.membership_fingerprint});
    try w.print("pub const count: usize = {d};\n", .{listing.entries.len});
    try w.print("pub const ids: [{d}][]const u8 = .{{", .{listing.entries.len});
    for (listing.entries) |entry| {
        try w.print(" \"{s}\",", .{entry.id});
    }
    try w.writeAll(" };\n");

    try w.print("pub const manifests: [{d}]h.Manifest = .{{", .{listing.entries.len});
    for (listing.entries) |entry| {
        const identifier = try integrationIdentifier(allocator, entry.id);
        defer allocator.free(identifier);
        try w.print("{s}.manifest,", .{identifier});
    }
    try w.writeAll(" };\n");

    // Generated typed dispatch adapter. Driver values live in a tagged union;
    // the runtime keeps each instance at a stable heap address until shutdown.
    if (listing.entries.len == 0) {
        try w.writeAll("const driver_modules = .{};\n");
        try w.writeAll("const driver_tags = .{};\n");
        try w.writeAll("pub const AnyDriver = union(enum) { none: void };\n");
    } else {
        try w.writeAll("const driver_modules = .{");
        for (listing.entries) |entry| {
            const identifier = try integrationIdentifier(allocator, entry.id);
            defer allocator.free(identifier);
            try w.print(" {s},", .{identifier});
        }
        try w.writeAll(" };\n");
        try w.writeAll("const driver_tags = .{");
        for (listing.entries) |entry| {
            const identifier = try integrationIdentifier(allocator, entry.id);
            defer allocator.free(identifier);
            try w.print(" \"{s}\",", .{identifier});
        }
        try w.writeAll(" };\n");
        try w.writeAll("pub const AnyDriver = union(enum) {\n    none: void,\n");
        for (listing.entries) |entry| {
            const identifier = try integrationIdentifier(allocator, entry.id);
            defer allocator.free(identifier);
            try w.print("    {s}: {s}.Driver,\n", .{ identifier, identifier });
        }
        try w.writeAll("};\n");
    }

    try w.writeAll(adapter_source);

    return allocating.toOwnedSlice();
}

const adapter_source =
    \\
    \\pub const DriverHook = enum {
    \\    poll,
    \\    execute,
    \\    deinit,
    \\    identify,
    \\    discover,
    \\    on_advertisement,
    \\    on_gatt_value,
    \\};
    \\
    \\pub const DriverMeta = struct {
    \\    id: []const u8,
    \\    manifest: h.Manifest,
    \\    has_poll: bool,
    \\    has_execute: bool,
    \\    has_deinit: bool,
    \\    has_identify: bool,
    \\    has_discover: bool,
    \\    has_on_advertisement: bool,
    \\    has_on_gatt_value: bool,
    \\
    \\    pub fn has(self: DriverMeta, hook: DriverHook) bool {
    \\        return switch (hook) {
    \\            .poll => self.has_poll,
    \\            .execute => self.has_execute,
    \\            .deinit => self.has_deinit,
    \\            .identify => self.has_identify,
    \\            .discover => self.has_discover,
    \\            .on_advertisement => self.has_on_advertisement,
    \\            .on_gatt_value => self.has_on_gatt_value,
    \\        };
    \\    }
    \\};
    \\
    \\pub const drivers: [count]DriverMeta = blk: {
    \\    var list: [count]DriverMeta = undefined;
    \\    for (driver_modules, ids, 0..) |mod, id, index| {
    \\        list[index] = .{
    \\            .id = id,
    \\            .manifest = mod.manifest,
    \\            .has_poll = @hasDecl(mod.Driver, "poll"),
    \\            .has_execute = @hasDecl(mod.Driver, "execute"),
    \\            .has_deinit = @hasDecl(mod.Driver, "deinit"),
    \\            .has_identify = @hasDecl(mod, "identify"),
    \\            .has_discover = @hasDecl(mod, "discover"),
    \\            .has_on_advertisement = @hasDecl(mod.Driver, "onAdvertisement"),
    \\            .has_on_gatt_value = @hasDecl(mod.Driver, "onGattValue"),
    \\        };
    \\    }
    \\    break :blk list;
    \\};
    \\
    \\pub fn driverIndex(id: []const u8) ?usize {
    \\    inline for (ids, 0..) |known, index| {
    \\        if (std.mem.eql(u8, known, id)) return index;
    \\    }
    \\    return null;
    \\}
    \\
    \\pub const MatchKind = enum { mdns, ssdp, vendor, ble };
    \\
    \\pub const MatchIndexEntry = struct {
    \\    service: []const u8,
    \\    driver_id: []const u8,
    \\    driver_index: usize,
    \\};
    \\
    \\pub const BleIndexEntry = struct {
    \\    service_uuid: ?[16]u8,
    \\    company_id: ?u16,
    \\    manufacturer_prefix: []const u8,
    \\    driver_id: []const u8,
    \\    driver_index: usize,
    \\};
    \\
    \\pub const ServiceIndex = struct {
    \\    mdns: []const MatchIndexEntry,
    \\    ssdp: []const MatchIndexEntry,
    \\    vendor: []const MatchIndexEntry,
    \\    ble: []const BleIndexEntry,
    \\};
    \\
    \\fn isMatchKind(match: h.Match, comptime kind: MatchKind) bool {
    \\    return switch (kind) {
    \\        .mdns => switch (match) {
    \\            .mdns => true,
    \\            else => false,
    \\        },
    \\        .ssdp => switch (match) {
    \\            .ssdp => true,
    \\            else => false,
    \\        },
    \\        .vendor => switch (match) {
    \\            .vendor => true,
    \\            else => false,
    \\        },
    \\        .ble => switch (match) {
    \\            .ble => true,
    \\            else => false,
    \\        },
    \\    };
    \\}
    \\
    \\fn countMatches(comptime items: []const h.Manifest, comptime kind: MatchKind) usize {
    \\    var total: usize = 0;
    \\    for (items) |manifest| {
    \\        for (manifest.matches) |match| {
    \\            if (isMatchKind(match, kind)) total += 1;
    \\        }
    \\    }
    \\    return total;
    \\}
    \\
    \\fn matchService(match: h.Match, comptime kind: MatchKind) []const u8 {
    \\    return switch (kind) {
    \\        .mdns => switch (match) {
    \\            .mdns => |service| service,
    \\            else => "",
    \\        },
    \\        .ssdp => switch (match) {
    \\            .ssdp => |service| service,
    \\            else => "",
    \\        },
    \\        .vendor => switch (match) {
    \\            .vendor => |service| service,
    \\            else => "",
    \\        },
    \\        .ble => "",
    \\    };
    \\}
    \\
    \\fn serviceEntryLess(a: MatchIndexEntry, b: MatchIndexEntry) bool {
    \\    const order = std.mem.order(u8, a.service, b.service);
    \\    if (order != .eq) return order == .lt;
    \\    if (a.driver_index != b.driver_index) return a.driver_index < b.driver_index;
    \\    return std.mem.order(u8, a.driver_id, b.driver_id) == .lt;
    \\}
    \\
    \\fn sortServiceEntries(entries: []MatchIndexEntry) void {
    \\    var index: usize = 1;
    \\    while (index < entries.len) : (index += 1) {
    \\        var cursor = index;
    \\        while (cursor > 0 and serviceEntryLess(entries[cursor], entries[cursor - 1])) : (cursor -= 1) {
    \\            const swap = entries[cursor - 1];
    \\            entries[cursor - 1] = entries[cursor];
    \\            entries[cursor] = swap;
    \\        }
    \\    }
    \\}
    \\
    \\fn buildMatches(comptime items: []const h.Manifest, comptime kind: MatchKind) [countMatches(items, kind)]MatchIndexEntry {
    \\    @setEvalBranchQuota(200_000);
    \\    var entries: [countMatches(items, kind)]MatchIndexEntry = undefined;
    \\    var produced: usize = 0;
    \\    for (items, 0..) |manifest, index| {
    \\        for (manifest.matches) |match| {
    \\            if (!isMatchKind(match, kind)) continue;
    \\            entries[produced] = .{
    \\                .service = matchService(match, kind),
    \\                .driver_id = manifest.id,
    \\                .driver_index = index,
    \\            };
    \\            produced += 1;
    \\        }
    \\    }
    \\    sortServiceEntries(entries[0..]);
    \\    return entries;
    \\}
    \\
    \\fn countBleMatches(comptime items: []const h.Manifest) usize {
    \\    var total: usize = 0;
    \\    for (items) |manifest| {
    \\        for (manifest.matches) |match| {
    \\            if (isMatchKind(match, .ble)) total += 1;
    \\        }
    \\    }
    \\    return total;
    \\}
    \\
    \\fn bleEntryLess(a: BleIndexEntry, b: BleIndexEntry) bool {
    \\    if (a.driver_index != b.driver_index) return a.driver_index < b.driver_index;
    \\    if (a.company_id != null and b.company_id != null) {
    \\        if (a.company_id.? != b.company_id.?) return a.company_id.? < b.company_id.?;
    \\    } else if (a.company_id != null) {
    \\        return true;
    \\    } else if (b.company_id != null) {
    \\        return false;
    \\    }
    \\    if (a.service_uuid != null and b.service_uuid != null) {
    \\        const order = std.mem.order(u8, &a.service_uuid.?, &b.service_uuid.?);
    \\        if (order != .eq) return order == .lt;
    \\    } else if (a.service_uuid != null) {
    \\        return true;
    \\    } else if (b.service_uuid != null) {
    \\        return false;
    \\    }
    \\    return std.mem.order(u8, a.manufacturer_prefix, b.manufacturer_prefix) == .lt;
    \\}
    \\
    \\fn sortBleEntries(entries: []BleIndexEntry) void {
    \\    var index: usize = 1;
    \\    while (index < entries.len) : (index += 1) {
    \\        var cursor = index;
    \\        while (cursor > 0 and bleEntryLess(entries[cursor], entries[cursor - 1])) : (cursor -= 1) {
    \\            const swap = entries[cursor - 1];
    \\            entries[cursor - 1] = entries[cursor];
    \\            entries[cursor] = swap;
    \\        }
    \\    }
    \\}
    \\
    \\fn buildBleMatches(comptime items: []const h.Manifest) [countBleMatches(items)]BleIndexEntry {
    \\    @setEvalBranchQuota(200_000);
    \\    var entries: [countBleMatches(items)]BleIndexEntry = undefined;
    \\    var produced: usize = 0;
    \\    for (items, 0..) |manifest, index| {
    \\        for (manifest.matches) |match| {
    \\            switch (match) {
    \\                .ble => |ble| {
    \\                    entries[produced] = .{
    \\                        .service_uuid = ble.service_uuid,
    \\                        .company_id = ble.company_id,
    \\                        .manufacturer_prefix = ble.manufacturer_prefix,
    \\                        .driver_id = manifest.id,
    \\                        .driver_index = index,
    \\                    };
    \\                    produced += 1;
    \\                },
    \\                else => {},
    \\            }
    \\        }
    \\    }
    \\    sortBleEntries(entries[0..]);
    \\    return entries;
    \\}
    \\
    \\const mdns_match_entries = buildMatches(&manifests, .mdns);
    \\const ssdp_match_entries = buildMatches(&manifests, .ssdp);
    \\const vendor_match_entries = buildMatches(&manifests, .vendor);
    \\const ble_match_entries = buildBleMatches(&manifests);
    \\
    \\pub const service_index: ServiceIndex = .{
    \\    .mdns = mdns_match_entries[0..],
    \\    .ssdp = ssdp_match_entries[0..],
    \\    .vendor = vendor_match_entries[0..],
    \\    .ble = ble_match_entries[0..],
    \\};
    \\
    \\pub fn setup(driver_index: usize, flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
    \\    inline for (driver_modules, 0..) |mod, index| {
    \\        if (driver_index == index) return mod.Driver.setup(flow, input);
    \\    }
    \\    return error.InvalidConfig;
    \\}
    \\
    \\pub fn initDriver(driver_index: usize, ctx: *h.Context, config: h.InstanceConfig, out: *AnyDriver) h.DriverError!void {
    \\    inline for (driver_modules, driver_tags, 0..) |mod, tag, index| {
    \\        if (driver_index == index) {
    \\            const driver = try mod.Driver.init(ctx, config);
    \\            out.* = @unionInit(AnyDriver, tag, driver);
    \\            return;
    \\        }
    \\    }
    \\    return error.InvalidConfig;
    \\}
    \\
    \\pub fn enumerate(any: *AnyDriver, sink: *h.Inventory) h.DriverError!void {
    \\    inline for (driver_modules, driver_tags, 0..) |mod, tag, index| {
    \\        _ = index;
    \\        if (std.meta.activeTag(any.*) == @field(std.meta.Tag(AnyDriver), tag)) {
    \\            const driver: *mod.Driver = &@field(any.*, tag);
    \\            return mod.Driver.enumerate(driver, sink);
    \\        }
    \\    }
    \\    return error.Unsupported;
    \\}
    \\
    \\pub fn refresh(any: *AnyDriver, out: *h.Sink) h.DriverError!void {
    \\    inline for (driver_modules, driver_tags, 0..) |mod, tag, index| {
    \\        _ = index;
    \\        if (std.meta.activeTag(any.*) == @field(std.meta.Tag(AnyDriver), tag)) {
    \\            const driver: *mod.Driver = &@field(any.*, tag);
    \\            return mod.Driver.refresh(driver, out);
    \\        }
    \\    }
    \\    return error.Unsupported;
    \\}
    \\
    \\pub fn poll(any: *AnyDriver, out: *h.Sink, budget_ms: u32) h.DriverError!void {
    \\    inline for (driver_modules, driver_tags, 0..) |mod, tag, index| {
    \\        _ = index;
    \\        if (std.meta.activeTag(any.*) == @field(std.meta.Tag(AnyDriver), tag)) {
    \\            const driver: *mod.Driver = &@field(any.*, tag);
    \\            if (@hasDecl(mod.Driver, "poll")) return mod.Driver.poll(driver, out, budget_ms);
    \\            return error.Unsupported;
    \\        }
    \\    }
    \\    return error.Unsupported;
    \\}
    \\
    \\pub fn execute(any: *AnyDriver, cmd: h.Write) h.DriverError!h.Delivery {
    \\    inline for (driver_modules, driver_tags, 0..) |mod, tag, index| {
    \\        _ = index;
    \\        if (std.meta.activeTag(any.*) == @field(std.meta.Tag(AnyDriver), tag)) {
    \\            const driver: *mod.Driver = &@field(any.*, tag);
    \\            if (@hasDecl(mod.Driver, "execute")) return mod.Driver.execute(driver, cmd);
    \\            return error.Unsupported;
    \\        }
    \\    }
    \\    return error.Unsupported;
    \\}
    \\
    \\pub fn deinitDriver(any: *AnyDriver) void {
    \\    inline for (driver_modules, driver_tags, 0..) |mod, tag, index| {
    \\        _ = index;
    \\        if (std.meta.activeTag(any.*) == @field(std.meta.Tag(AnyDriver), tag)) {
    \\            const driver: *mod.Driver = &@field(any.*, tag);
    \\            if (@hasDecl(mod.Driver, "deinit")) mod.Driver.deinit(driver);
    \\            any.* = .{ .none = {} };
    \\            return;
    \\        }
    \\    }
    \\}
    \\
    \\pub fn identify(driver_index: usize, ad: h.Advertisement) ?h.Hint {
    \\    inline for (driver_modules, 0..) |mod, index| {
    \\        if (driver_index == index) {
    \\            if (@hasDecl(mod, "identify")) return mod.identify(ad);
    \\            return null;
    \\        }
    \\    }
    \\    return null;
    \\}
    \\
    \\pub fn discover(driver_index: usize, ctx: *h.DiscoveryContext) h.DriverError!void {
    \\    inline for (driver_modules, 0..) |mod, index| {
    \\        if (driver_index == index) {
    \\            if (@hasDecl(mod, "discover")) return mod.discover(ctx);
    \\            return error.Unsupported;
    \\        }
    \\    }
    \\    return error.Unsupported;
    \\}
    \\
    \\pub fn onAdvertisement(any: *AnyDriver, ad: h.BleReport, out: *h.Sink) h.DriverError!void {
    \\    inline for (driver_modules, driver_tags, 0..) |mod, tag, index| {
    \\        _ = index;
    \\        if (std.meta.activeTag(any.*) == @field(std.meta.Tag(AnyDriver), tag)) {
    \\            const driver: *mod.Driver = &@field(any.*, tag);
    \\            if (@hasDecl(mod.Driver, "onAdvertisement")) return mod.Driver.onAdvertisement(driver, ad, out);
    \\            return error.Unsupported;
    \\        }
    \\    }
    \\    return error.Unsupported;
    \\}
    \\
    \\pub fn onGattValue(any: *AnyDriver, value: h.GattValue, out: *h.Sink) h.DriverError!void {
    \\    inline for (driver_modules, driver_tags, 0..) |mod, tag, index| {
    \\        _ = index;
    \\        if (std.meta.activeTag(any.*) == @field(std.meta.Tag(AnyDriver), tag)) {
    \\            const driver: *mod.Driver = &@field(any.*, tag);
    \\            if (@hasDecl(mod.Driver, "onGattValue")) return mod.Driver.onGattValue(driver, value, out);
    \\            return error.Unsupported;
    \\        }
    \\    }
    \\    return error.Unsupported;
    \\}
    \\
;

fn integrationIdentifier(allocator: Allocator, id: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "integration_{s}", .{id});
}

fn isLowerAlpha(character: u8) bool {
    return character >= 'a' and character <= 'z';
}

fn isDigit(character: u8) bool {
    return character >= '0' and character <= '9';
}

fn lessThan(a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn sortEntries(entries: []Entry) void {
    std.mem.sort(Entry, entries, {}, lessEntry);
}

fn lessEntry(_: void, a: Entry, b: Entry) bool {
    return lessThan(a.id, b.id);
}

fn sortMembership(records: []MembershipRecord) void {
    std.mem.sort(MembershipRecord, records, {}, lessMembership);
}

fn lessMembership(_: void, a: MembershipRecord, b: MembershipRecord) bool {
    return lessThan(a.name, b.name);
}

fn fingerprintMembership(allocator: Allocator, records: []const MembershipRecord) Allocator.Error![]u8 {
    var hash = std.hash.Fnv1a_64.init();
    for (records) |record| {
        hash.update(record.name);
        var kind = [_]u8{@intFromEnum(record.kind)};
        hash.update(&kind);
        var root_flag = [_]u8{@intFromBool(record.has_root)};
        hash.update(&root_flag);
    }
    return std.fmt.allocPrint(allocator, "{x:0>16}", .{hash.final()});
}

test "registry generator API" {
    try std.testing.expect(isValidIntegrationName("sample"));
}
