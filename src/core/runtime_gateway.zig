const std = @import("std");
const h = @import("home");

const max_interfaces = 16;
const max_bytes = 64 * 1024;
const Gateway = h.DiscoveryContext.Gateway;

/// A point-in-time view of kernel routes, not evidence of device identity.
/// Only interface names are borrowed, from the caller's approved list.
pub const Table = struct {
    entries: [max_interfaces]Gateway = undefined,
    count: usize = 0,

    pub fn read(io: std.Io, path: []const u8, interfaces: []const h.Interface) !Table {
        if (interfaces.len == 0) return .{};
        if (interfaces.len > max_interfaces) return error.TooManyInterfaces;
        const file = try std.Io.Dir.cwd().openFile(io, path, .{});
        defer file.close(io);
        // procfs reports a file size of zero. Bound both the line and the
        // entire snapshot, and never publish a partially read table.
        var buffer: [256]u8 = undefined;
        var reader = file.readerStreaming(io, &buffer);
        var total: usize = 0;
        var best: [max_interfaces]?Route = @splat(null);
        while (true) {
            const line = reader.interface.takeDelimiterInclusive('\n') catch |err| switch (err) {
                error.EndOfStream => {
                    if (total == 0 or reader.interface.bufferedLen() != 0) return error.InvalidRouteTable;
                    break;
                },
                error.ReadFailed => return reader.err.?,
                error.StreamTooLong => return error.RouteTableTooLarge,
            };
            const is_header = total == 0;
            total += line.len;
            if (total > max_bytes) return error.RouteTableTooLarge;
            const cols = try columns(line);
            if (is_header) {
                for (cols, comptime try columns(header)) |actual, expected| {
                    if (!std.mem.eql(u8, actual, expected)) return error.InvalidRouteTable;
                }
                continue;
            }
            const route = try Route.parse(cols) orelse continue;
            for (interfaces, 0..) |iface, i| {
                if (!std.mem.eql(u8, iface.name, cols[0])) continue;
                if (best[i] == null or route.metric < best[i].?.metric) {
                    best[i] = route;
                } else if (route.metric == best[i].?.metric and route.peer != best[i].?.peer) {
                    best[i].?.ambiguous = true;
                }
                break;
            }
        }

        var table: Table = .{};
        for (interfaces, best[0..interfaces.len]) |iface, selected| {
            const route = selected orelse continue;
            if (route.ambiguous) continue;
            // Linux prints network-order address bytes as a native integer.
            // Apply policy AFTER ranking: never fall back to a worse route.
            const address: [4]u8 = @bitCast(route.peer);
            if (!h.lan_address.privateIpv4(address)) continue;
            table.entries[table.count] = .{ .interface = iface.name, .address = address };
            table.count += 1;
        }
        return table;
    }

    pub fn gateways(self: *const Table) []const Gateway {
        return self.entries[0..self.count];
    }

    pub fn contains(self: *const Table, interface: []const u8, address: []const u8) bool {
        const ip = std.Io.net.Ip4Address.parse(address, 0) catch return false;
        for (self.gateways()) |gateway| {
            if (std.mem.eql(u8, gateway.interface, interface) and std.mem.eql(u8, &gateway.address, &ip.bytes)) return true;
        }
        return false;
    }
};

const Columns = [11][]const u8;

fn columns(line: []const u8) !Columns {
    var tokens = std.mem.tokenizeAny(u8, line, " \t\n");
    var result: Columns = undefined;
    for (&result) |*column| column.* = tokens.next() orelse return error.InvalidRouteTable;
    if (tokens.next() != null) return error.InvalidRouteTable;
    return result;
}

fn number(text: []const u8, comptime base: u8) !u32 {
    // parseUnsigned accepts underscores; kernel fields do not.
    if (std.mem.findScalar(u8, text, '_') != null) return error.InvalidRouteTable;
    return std.fmt.parseUnsigned(u32, text, base) catch error.InvalidRouteTable;
}

const Route = struct {
    peer: u32,
    metric: u32,
    ambiguous: bool = false,

    fn parse(cols: Columns) !?Route {
        if (cols[0].len > 15 or cols[1].len != 8 or cols[2].len != 8 or cols[3].len != 4 or cols[7].len != 8)
            return error.InvalidRouteTable;
        const destination = try number(cols[1], 16);
        const peer = try number(cols[2], 16);
        const flags = try number(cols[3], 16);
        const metric = try number(cols[6], 10);
        const mask = try number(cols[7], 16);
        for ([_]usize{ 4, 5, 8, 9, 10 }) |i| _ = try number(cols[i], 10);

        if (destination != 0 or mask != 0 or std.mem.eql(u8, cols[0], "lo")) return null;
        const up_gateway = 0x0001 | 0x0002;
        const reject = 0x0200;
        if (flags & up_gateway != up_gateway or flags & reject != 0) return null;
        return .{ .peer = peer, .metric = metric };
    }
};

const header = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT   \n";
const approved = [_]h.Interface{.{ .name = "lan0" }};

fn fixture(tmp: *std.testing.TmpDir, data: []const u8, interfaces: []const h.Interface) !Table {
    const io = std.testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "route", .data = data });
    var path: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPathFile(io, "route", &path);
    return Table.read(io, path[0..len], interfaces);
}

test "approved default gateway follows the current lowest metric route" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const first = try fixture(&tmp, header ++
        "lan0\t00000000\t0201A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0  \n" ++
        "lan0\t00000000\t0101A8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0   \n", &approved);
    try std.testing.expectEqual(1, first.gateways().len);
    try std.testing.expect(first.contains("lan0", "192.168.1.1"));
    try std.testing.expect(!first.contains("lan0", "192.168.1.2"));
    try std.testing.expect(!first.contains("lan1", "192.168.1.1"));

    const second = try fixture(&tmp, header ++ "lan0 00000000 0201A8C0 0003 0 0 100 00000000 0 0 0\n", &approved);
    try std.testing.expect(!second.contains("lan0", "192.168.1.1"));
    try std.testing.expect(second.contains("lan0", "192.168.1.2"));
}

test "one unambiguous default per approved interface, ignoring redundant routes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const table = try fixture(&tmp, header ++
        "lan0 00000000 0100000A 0003 0 0 10 00000000 0 0 0\n" ++
        "lan0 00000000 0200000A 0003 0 0 10 00000000 0 0 0\n" ++
        "lan0 00000000 0100000A 0003 0 0 10 00000000 0 0 0\n" ++
        "lan0 00000000 0300000A 0003 0 0 11 00000000 0 0 0\n" ++
        "lan1 00000000 0100000A 0003 0 0 10 00000000 0 0 0\n" ++
        "lan1 00000000 0200000A 0003 0 0 10 00000000 0 0 0\n" ++
        "lan1 00000000 010010AC 0003 0 0 0 00000000 0 0 0\n" ++
        "lan1 00000000 010010AC 0003 0 0 0 00000000 0 0 0\n" ++
        "lan2 00000000 0100000A 0003 0 0 0 00000000 0 0 0\n", &.{ .{ .name = "lan0" }, .{ .name = "lan1" }, .{ .name = "lan2" } });
    try std.testing.expectEqual(2, table.gateways().len);
    try std.testing.expect(table.contains("lan1", "172.16.0.1"));
    try std.testing.expect(table.contains("lan2", "10.0.0.1"));
    try std.testing.expect(!table.contains("lan1", "router.local"));
    try std.testing.expect(!table.contains("lan1", "172.16.0.1:443"));
}

test "exclude unapproved, loopback, non-default, down, direct and rejected routes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const table = try fixture(&tmp, header ++
        "lan01 00000000 0100000A 0003 0 0 0 00000000 0 0 0\n" ++
        "lo 00000000 0100000A 0003 0 0 0 00000000 0 0 0\n" ++
        "lan0 00000001 0100000A 0003 0 0 0 00000000 0 0 0\n" ++
        "lan0 00000000 0100000A 0003 0 0 0 00000080 0 0 0\n" ++
        "lan0 00000000 0100000A 0002 0 0 0 00000000 0 0 0\n" ++
        "lan0 00000000 0100000A 0001 0 0 0 00000000 0 0 0\n" ++
        "lan0 00000000 0100000A 0203 0 0 0 00000000 0 0 0\n", &.{ .{ .name = "lan0" }, .{ .name = "lo" }, .{ .name = "" } });
    try std.testing.expectEqual(0, table.gateways().len);
}

test "disallowed winning gateway never promotes a private secondary" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    inline for (.{ "08080808", "0100007F", "FEA9FEA9", "01644064", "010200C0", "FFFFFFFF", "010000E0", "00000000" }) |peer| {
        const table = try fixture(&tmp, header ++
            "lan0 00000000 0100000A 0003 0 0 10 00000000 0 0 0\n" ++
            "lan0 00000000 " ++ peer ++ " 0003 0 0 5 00000000 0 0 0\n", &approved);
        try std.testing.expectEqual(0, table.gateways().len);
    }
}

test "malformed, incomplete or oversized snapshots cannot yield partial results" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const row = "lan0 00000000 0100000A 0003 0 0 10 00000000 0 0 0\n";
    inline for (.{
        "",
        row,
        header ++ row ++ row[0 .. row.len - 1],
        header ++ row ++ "lan0 00000000 0100000A 0003 0 0 0 00000000\n",
        header ++ row ++ "lan0 00000000 0100000G 0003 0 0 0 00000000 0 0 0\n",
        header ++ row ++ "lan0 00000000 0100000A 0003 0 0 0_0 00000000 0 0 0\n",
        header ++ row ++ "lan0 00000000 0100000A 0003 0 0 4294967296 00000000 0 0 0\n",
        header ++ row ++ "lan0 00000000 0100000A 0003 0 0 0 00000000 0 0 0 extra\n",
    }) |data| try std.testing.expectError(error.InvalidRouteTable, fixture(&tmp, data, &approved));
    const padding: [257]u8 = @splat(' ');
    try std.testing.expectError(error.RouteTableTooLarge, fixture(&tmp, header ++ row ++ padding ++ "\n", &approved));
    const rows: [max_bytes / row.len + 1][row.len]u8 = @splat(row.*);
    const oversized: [rows.len * row.len]u8 = @bitCast(rows);
    try std.testing.expectError(error.RouteTableTooLarge, fixture(&tmp, header ++ oversized, &approved));
    const too_many: [17]h.Interface = @splat(approved[0]);
    try std.testing.expectError(error.TooManyInterfaces, fixture(&tmp, header ++ row, &too_many));
}
