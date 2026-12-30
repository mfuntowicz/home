const std = @import("std");
const h = @import("home");
const ipc = @import("ipc");

const Hash = std.crypto.hash.sha2.Sha256;
const Digest = [32]u8;

pub const Plan = struct {
    snapshot_id: []const u8,
    full: bool,
    // Only deltas need a mask. Its indices are raw capability slots, not wire rows.
    changed: []const bool = &.{},
};

const Observation = struct {
    revision: u64,
    digest: Digest,
};

/// One local projection, shared by all pollers. No model or request slices survive a poll.
pub const Tracker = struct {
    generation: u64 = 0,
    revision: u64 = 0,
    topology: Digest = undefined,
    observations: std.ArrayList(?Observation) = .empty,

    pub fn deinit(self: *Tracker, allocator: std.mem.Allocator) void {
        self.observations.deinit(allocator);
    }

    pub fn prepare(self: *Tracker, allocator: std.mem.Allocator, scratch: std.mem.Allocator, state: anytype, request: ipc.SnapshotPart, epoch: []const u8) !Plan {
        const base = self.generation;
        var cursor: [32]u8 = undefined;
        const expected = std.fmt.bufPrint(&cursor, "poll:{d}", .{base}) catch unreachable;
        var full = base == 0 or !std.mem.eql(u8, request.epoch, epoch) or !std.mem.eql(u8, request.snapshot_id, expected);

        // Row tags separate the three variable-length lists. Include only fields
        // projected by handleSnapshot, not handles, receipt clocks or driver data.
        var hash = Hash.init(.{});
        addString(&hash, epoch);
        for (state.areas.items) |*area| {
            if (area.tombstoned) continue;
            hash.update("A");
            hash.update(&area.id.bytes);
            addString(&hash, area.name);
            addOptional(&hash, area.parent);
        }
        for (state.devices.items) |*device| {
            if (device.tombstoned) continue;
            hash.update("D");
            hash.update(&device.id.bytes);
            hash.update(&device.instance_id.bytes);
            addString(&hash, device.displayName());
            addOptional(&hash, device.area_id);
            hash.update(&.{@intFromBool(device.reachability != .@"unreachable")});
        }

        const caps = state.capabilities.items;
        try self.observations.ensureTotalCapacity(allocator, caps.len);
        var visible: usize = 0;
        var revision: u64 = 0;
        var changed = false;
        var mask: []bool = &.{};
        for (caps, 0..) |*cap, slot| {
            if (cap.tombstoned) continue;
            revision = @max(revision, cap.state.revision);
            const device = state.deviceById(cap.device_id) orelse continue;
            if (device.tombstoned) continue;
            const desc = &cap.descriptor;
            var access = desc.access;
            if (access != .read) {
                const instance = state.instanceById(device.instance_id);
                if (instance == null or !instance.?.enabled) access = .read;
            }
            hash.update("C");
            hash.update(&cap.id.bytes);
            hash.update(&cap.device_id.bytes);
            hash.update(&.{ @backingInt(cap.kind), @backingInt(desc.unit), @backingInt(access), desc.precision });
            addOptional(&hash, desc.min);
            addOptional(&hash, desc.max);
            addOptional(&hash, desc.step);
            hash.update(std.mem.asBytes(&desc.enum_symbols.len));
            for (desc.enum_symbols) |symbol| addString(&hash, symbol);

            // Descriptor order binds each digest to its target and device. A
            // change to that order invalidates the whole delta below.
            const row = observation(&cap.state);
            const index = visible;
            visible += 1;
            if (index == self.observations.items.len) {
                self.observations.appendAssumeCapacity(row);
                full = true;
                continue;
            }
            const previous = &self.observations.items[index];
            if (std.meta.eql(previous.*, row)) continue;
            changed = true;
            if (previous.*) |*old| {
                if (row == null or row.?.revision < old.revision) full = true;
            }
            if (!full) {
                if (mask.len == 0) {
                    mask = try scratch.alloc(bool, caps.len);
                    @memset(mask, false);
                }
                mask[slot] = true;
            }
            previous.* = row;
        }
        self.observations.items.len = visible;
        const topology = finish(&hash);
        if (base == 0 or !std.mem.eql(u8, &self.topology, &topology)) {
            self.topology = topology;
            full = true;
            changed = true;
        }
        // The aggregate is not a cursor. A rollback or a header-only change
        // cannot be expressed as a forward observation delta or a same reply.
        if (revision != self.revision) {
            if (revision < self.revision or !changed) full = true;
            self.revision = revision;
            changed = true;
        }
        if (changed) self.generation += 1;
        if (full) return .{ .snapshot_id = try std.fmt.allocPrint(scratch, "full:{d}", .{self.generation}), .full = true };
        if (!changed) return .{ .snapshot_id = try std.fmt.allocPrint(scratch, "same:{d}", .{base}), .full = false };
        return .{
            .snapshot_id = try std.fmt.allocPrint(scratch, "delta:{d}:{d}", .{ base, self.generation }),
            .full = false,
            .changed = mask,
        };
    }
};

fn observation(state: *const h.CapabilityState) ?Observation {
    const reported = state.reported orelse return null;
    var hash = Hash.init(.{});
    addValue(&hash, reported);
    hash.update(&.{@backingInt(state.quality)});
    hash.update(std.mem.asBytes(&state.observed_utc_ms));
    addOptional(&hash, state.desired);
    addOptional(&hash, state.pending_command_id);
    return .{ .revision = state.revision, .digest = finish(&hash) };
}

fn addValue(hash: *Hash, value: h.Value) void {
    hash.update(&.{@backingInt(std.meta.activeTag(value))});
    switch (value) {
        .boolean => |b| hash.update(&.{@intFromBool(b)}),
        .integer => |n| hash.update(std.mem.asBytes(&n)),
        .symbol => |s| addString(hash, s),
        .rgb => |rgb| hash.update(&rgb),
        .trigger => {},
    }
}

fn addOptional(hash: *Hash, optional: anytype) void {
    hash.update(&.{@intFromBool(optional != null)});
    if (optional) |value| switch (@TypeOf(value)) {
        h.PublicId => hash.update(&value.bytes),
        h.Value => addValue(hash, value),
        i64 => hash.update(std.mem.asBytes(&value)),
        [16]u8 => hash.update(&value),
        else => @compileError("unsupported snapshot field"),
    };
}

fn addString(hash: *Hash, bytes: []const u8) void {
    hash.update(std.mem.asBytes(&bytes.len));
    hash.update(bytes);
}

fn finish(hash: *Hash) Digest {
    var result: Digest = undefined;
    hash.final(&result);
    return result;
}
