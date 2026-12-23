const std = @import("std");
const blocklist = @import("blocklist");

const usage_text =
    "Usage:\n" ++
    "  blocklistc compile --format plain|hosts|adblock --input <path> --output <path> [options]\n" ++
    "  blocklistc validate <snapshot>\n" ++
    "  blocklistc bench <snapshot>  compare sorted and indexed lookups on a v2 snapshot\n" ++
    "\n" ++
    "Compile options:\n" ++
    "  --format=plain|hosts|adblock  input format (default: plain)\n" ++
    "  --input=<path>             source text path\n" ++
    "  --output=<path>            snapshot output path\n" ++
    "  --default-mode=exact|subtree  bare-name mode (default: subtree)\n" ++
    "  --max-input-bytes=<n>       input byte limit\n" ++
    "  --max-line-bytes=<n>        line byte limit\n" ++
    "  --max-entries=<n>           input entry limit\n" ++
    "  --max-work=<n>              parsing work limit\n" ++
    "  --max-name-bytes=<n>        canonical name byte limit\n" ++
    "  --max-label-bytes=<n>       label byte limit\n" ++
    "  --max-labels=<n>            labels-per-name limit\n" ++
    "\n" ++
    "Plain input accepts exact:name and subtree:name prefixes; hosts input\n" ++
    "accepts sink addresses 0.0.0.0, 127.0.0.1, ::, or ::1. Adblock accepts\n" ++
    "only [Adblock Plus], ! comments and ||domain^ rules (always subtree).\n";

fn printUsage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io, usage_text);
}

fn writeError(io: std.Io, comptime format: []const u8, args: anytype) !void {
    var buf: [512]u8 = undefined;
    const text = std.fmt.bufPrint(buf[0..], format, args) catch "blocklistc: error\n";
    try std.Io.File.stderr().writeStreamingAll(io, text);
}

fn failUsage(io: std.Io, comptime format: []const u8, args: anytype) !u8 {
    var buf: [512]u8 = undefined;
    const text = std.fmt.bufPrint(buf[0..], format, args) catch "blocklistc: invalid arguments\n";
    try std.Io.File.stderr().writeStreamingAll(io, text);
    try printUsage(io);
    return 2;
}

const OptionValue = union(enum) {
    not_option,
    missing,
    value: []const u8,
};

fn optionValue(args: []const []const u8, index: *usize, arg: []const u8, name: []const u8) OptionValue {
    if (std.mem.eql(u8, arg, name)) {
        if (index.* + 1 >= args.len) return .missing;
        index.* += 1;
        return .{ .value = args[index.*] };
    }
    if (arg.len > name.len and std.mem.startsWith(u8, arg, name) and arg[name.len] == '=') {
        return .{ .value = arg[name.len + 1 ..] };
    }
    return .not_option;
}

fn writeOutput(io: std.Io, path: []const u8, data: []const u8) !void {
    if (std.fs.path.isAbsolute(path)) {
        var file = try std.Io.Dir.createFileAbsolute(io, path, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, data);
        try file.sync(io);
    } else {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = data });
    }
}

fn readBounded(io: std.Io, allocator: std.mem.Allocator, path: []const u8, limit: usize) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(limit));
}

fn runCompile(init: std.process.Init, allocator: std.mem.Allocator, args: []const []const u8) !u8 {
    var options = blocklist.CompileOptions{};
    var input_path: ?[]const u8 = null;
    var output_path: ?[]const u8 = null;
    var positional: std.ArrayList([]const u8) = .empty;
    defer positional.deinit(allocator);

    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try printUsage(init.io);
            return 0;
        }
        if (std.mem.eql(u8, arg, "--")) {
            index += 1;
            while (index < args.len) : (index += 1) try positional.append(allocator, args[index]);
            break;
        }

        switch (optionValue(args, &index, arg, "--input")) {
            .value => |value| {
                if (input_path != null) return failUsage(init.io, "blocklistc: --input specified twice\n", .{});
                input_path = value;
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --input\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--output")) {
            .value => |value| {
                if (output_path != null) return failUsage(init.io, "blocklistc: --output specified twice\n", .{});
                output_path = value;
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --output\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--format")) {
            .value => |value| {
                if (std.mem.eql(u8, value, "plain")) {
                    options.format = .plain;
                } else if (std.mem.eql(u8, value, "hosts")) {
                    options.format = .hosts;
                } else if (std.mem.eql(u8, value, "adblock")) {
                    options.format = .adblock;
                } else {
                    return failUsage(init.io, "blocklistc: unsupported --format '{s}'\n", .{value});
                }
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --format\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--default-mode")) {
            .value => |value| {
                if (std.mem.eql(u8, value, "exact")) {
                    options.default_mode = .exact;
                } else if (std.mem.eql(u8, value, "subtree")) {
                    options.default_mode = .subtree;
                } else {
                    return failUsage(init.io, "blocklistc: unsupported --default-mode '{s}'\n", .{value});
                }
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --default-mode\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--max-input-bytes")) {
            .value => |value| {
                options.max_input_bytes = std.fmt.parseInt(usize, value, 10) catch return failUsage(init.io, "blocklistc: invalid --max-input-bytes value '{s}'\n", .{value});
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --max-input-bytes\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--max-line-bytes")) {
            .value => |value| {
                options.max_line_bytes = std.fmt.parseInt(usize, value, 10) catch return failUsage(init.io, "blocklistc: invalid --max-line-bytes value '{s}'\n", .{value});
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --max-line-bytes\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--max-entries")) {
            .value => |value| {
                options.max_entries = std.fmt.parseInt(usize, value, 10) catch return failUsage(init.io, "blocklistc: invalid --max-entries value '{s}'\n", .{value});
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --max-entries\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--max-work")) {
            .value => |value| {
                options.max_work = std.fmt.parseInt(usize, value, 10) catch return failUsage(init.io, "blocklistc: invalid --max-work value '{s}'\n", .{value});
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --max-work\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--max-name-bytes")) {
            .value => |value| {
                options.max_name_bytes = std.fmt.parseInt(usize, value, 10) catch return failUsage(init.io, "blocklistc: invalid --max-name-bytes value '{s}'\n", .{value});
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --max-name-bytes\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--max-label-bytes")) {
            .value => |value| {
                options.max_label_bytes = std.fmt.parseInt(usize, value, 10) catch return failUsage(init.io, "blocklistc: invalid --max-label-bytes value '{s}'\n", .{value});
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --max-label-bytes\n", .{}),
            .not_option => {},
        }
        switch (optionValue(args, &index, arg, "--max-labels")) {
            .value => |value| {
                options.max_labels = std.fmt.parseInt(usize, value, 10) catch return failUsage(init.io, "blocklistc: invalid --max-labels value '{s}'\n", .{value});
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --max-labels\n", .{}),
            .not_option => {},
        }

        if (std.mem.startsWith(u8, arg, "--")) {
            return failUsage(init.io, "blocklistc: unknown option '{s}'\n", .{arg});
        }
        try positional.append(allocator, arg);
    }

    var positional_index: usize = 0;
    if (input_path == null and positional_index < positional.items.len) {
        input_path = positional.items[positional_index];
        positional_index += 1;
    }
    if (output_path == null and positional_index < positional.items.len) {
        output_path = positional.items[positional_index];
        positional_index += 1;
    }
    if (positional_index != positional.items.len) {
        return failUsage(init.io, "blocklistc: compile expects at most input and output paths\n", .{});
    }

    const input = input_path orelse return failUsage(init.io, "blocklistc: compile requires an input path\n", .{});
    const output = output_path orelse return failUsage(init.io, "blocklistc: compile requires an output path\n", .{});
    if (input.len == 0 or output.len == 0) return failUsage(init.io, "blocklistc: paths must not be empty\n", .{});

    const source = readBounded(init.io, allocator, input, blocklist.default_max_input_bytes + 1) catch |err| {
        if (err == error.StreamTooLong) {
            try writeError(init.io, "blocklistc: input exceeds the {d}-byte limit\n", .{blocklist.default_max_input_bytes});
        } else {
            try writeError(init.io, "blocklistc: cannot read '{s}': {s}\n", .{ input, @errorName(err) });
        }
        return 1;
    };

    const result = blocklist.compile(allocator, source, options) catch |err| {
        try writeError(init.io, "blocklistc: compile failed: {s}\n", .{@errorName(err)});
        return 1;
    };

    switch (result) {
        .err => |diag| {
            var buf: [512]u8 = undefined;
            const text = std.fmt.bufPrint(buf[0..], "blocklistc: {s}:{d}:{d}: error: {s} [{s}]\n", .{
                input,
                diag.line,
                diag.column,
                diag.message(),
                @tagName(diag.code),
            }) catch "blocklistc: invalid blocklist input\n";
            try std.Io.File.stderr().writeStreamingAll(init.io, text);
            return 1;
        },
        .ok => |snapshot_value| {
            var snapshot = snapshot_value;
            defer snapshot.deinit();
            writeOutput(init.io, output, snapshot.data()) catch |err| {
                try writeError(init.io, "blocklistc: cannot write '{s}': {s}\n", .{ output, @errorName(err) });
                return 1;
            };
            var buf: [256]u8 = undefined;
            const text = std.fmt.bufPrint(buf[0..], "compiled {s}: bytes={d} exact={d} subtree={d}\n", .{
                output,
                snapshot.data().len,
                snapshot.view.exactCount(),
                snapshot.view.subtreeCount(),
            }) catch "compiled blocklist snapshot\n";
            try std.Io.File.stdout().writeStreamingAll(init.io, text);
            return 0;
        },
    }
}

fn runValidate(init: std.process.Init, allocator: std.mem.Allocator, args: []const []const u8) !u8 {
    var input_path: ?[]const u8 = null;
    var positional: std.ArrayList([]const u8) = .empty;
    defer positional.deinit(allocator);

    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try printUsage(init.io);
            return 0;
        }
        switch (optionValue(args, &index, arg, "--input")) {
            .value => |value| {
                if (input_path != null) return failUsage(init.io, "blocklistc: --input specified twice\n", .{});
                input_path = value;
                continue;
            },
            .missing => return failUsage(init.io, "blocklistc: missing value for --input\n", .{}),
            .not_option => {},
        }
        if (std.mem.startsWith(u8, arg, "--")) {
            return failUsage(init.io, "blocklistc: unknown validate option '{s}'\n", .{arg});
        }
        try positional.append(allocator, arg);
    }

    if (input_path != null and positional.items.len != 0) {
        return failUsage(init.io, "blocklistc: provide the snapshot either positionally or with --input\n", .{});
    }
    if (input_path == null) {
        if (positional.items.len != 1) return failUsage(init.io, "blocklistc: validate requires exactly one snapshot path\n", .{});
        input_path = positional.items[0];
    }
    const input = input_path.?;
    if (input.len == 0) return failUsage(init.io, "blocklistc: snapshot path must not be empty\n", .{});

    const bytes = readBounded(init.io, allocator, input, blocklist.max_snapshot_bytes + 1) catch |err| {
        if (err == error.StreamTooLong) {
            try writeError(init.io, "blocklistc: snapshot exceeds the {d}-byte limit\n", .{blocklist.max_snapshot_bytes});
        } else {
            try writeError(init.io, "blocklistc: cannot read '{s}': {s}\n", .{ input, @errorName(err) });
        }
        return 1;
    };

    const view = blocklist.View.init(bytes) catch |err| {
        try writeError(init.io, "blocklistc: '{s}' is invalid: {s}\n", .{ input, @errorName(err) });
        return 1;
    };
    const digest_hex = std.fmt.bytesToHex(view.digest(), .lower);
    var buf: [256]u8 = undefined;
    const text = std.fmt.bufPrint(buf[0..], "ok version={d} bytes={d} exact={d} subtree={d} digest={s}\n", .{
        view.versionNumber(),
        bytes.len,
        view.exactCount(),
        view.subtreeCount(),
        digest_hex[0..],
    }) catch "ok\n";
    try std.Io.File.stdout().writeStreamingAll(init.io, text);
    return 0;
}

const BenchQuery = struct {
    bytes: [blocklist.max_name_bytes]u8 = undefined,
    len: usize,

    fn name(self: *const BenchQuery) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn timeLookups(io: std.Io, view: blocklist.View, queries: []const BenchQuery, comptime indexed: bool, expected_hits: usize) !u64 {
    var hits: usize = 0;
    const start = std.Io.Timestamp.now(io, .awake);
    for (queries) |*query| {
        const match = if (indexed) view.matchCanonical(query.name()) else view.matchSorted(query.name());
        hits += @intFromBool(match.blocked());
    }
    const elapsed = start.durationTo(std.Io.Timestamp.now(io, .awake)).toNanoseconds();
    if (hits != expected_hits) return error.LookupMismatch;
    return @intCast(elapsed);
}

fn runBench(init: std.process.Init, allocator: std.mem.Allocator, args: []const []const u8) !u8 {
    if (args.len != 1) return failUsage(init.io, "blocklistc: bench requires a snapshot path\n", .{});
    var snapshot = try blocklist.loadFromFile(allocator, init.io, args[0]);
    defer snapshot.deinit();
    const view = snapshot.view;
    if (view.indexBytes() == 0) return failUsage(init.io, "blocklistc: recompile the snapshot before benchmarking\n", .{});

    // Sample the whole dataset rather than repeatedly querying a hot handful
    // of labels. Build and cross-check the query set outside the timed loops.
    const queries = try allocator.alloc(BenchQuery, 16_384);
    defer allocator.free(queries);
    var state: u64 = 0x5eedd05;
    var hits: usize = 0;
    for (queries, 0..) |*query, i| {
        state = state *% 6364136223846793005 +% 1;
        const row = (state >> 32) % @as(u64, view.totalCount());
        const original = if (row < view.exactCount())
            view.entry(.exact, @intCast(row))
        else
            view.entry(.subtree, @intCast(row - view.exactCount()));
        const text = switch (i % 4) {
            0 => try std.fmt.bufPrint(&query.bytes, "{s}", .{original}),
            1 => if (original.len + 2 <= query.bytes.len)
                try std.fmt.bufPrint(&query.bytes, "x.{s}", .{original})
            else
                try std.fmt.bufPrint(&query.bytes, "{s}", .{original}),
            2 => if (original.len < query.bytes.len and std.mem.indexOfScalar(u8, original, '.').? < blocklist.max_label_bytes)
                try std.fmt.bufPrint(&query.bytes, "x{s}", .{original})
            else
                try std.fmt.bufPrint(&query.bytes, "x{x}.invalid.", .{state}),
            else => try std.fmt.bufPrint(&query.bytes, "host{x}.bench.invalid.", .{state}),
        };
        query.len = text.len;
        const sorted = view.matchSorted(text);
        const indexed = view.matchCanonical(text);
        if (sorted.exact != indexed.exact or sorted.subtree != indexed.subtree) return error.LookupMismatch;
        hits += @intFromBool(sorted.blocked());
    }

    const rounds = 4;
    var sorted_ns: u64 = 0;
    var indexed_ns: u64 = 0;
    for (0..rounds) |i| {
        if (i % 2 == 0) sorted_ns += try timeLookups(init.io, view, queries, false, hits);
        indexed_ns += try timeLookups(init.io, view, queries, true, hits);
        if (i % 2 != 0) sorted_ns += try timeLookups(init.io, view, queries, false, hits);
    }
    const count = rounds * queries.len;
    var buf: [512]u8 = undefined;
    try std.Io.File.stdout().writeStreamingAll(init.io, try std.fmt.bufPrint(&buf, "bytes={d} index_bytes={d} exact={d} subtree={d} queries={d} hits={d} sorted_ns_per_query={d} indexed_ns_per_query={d}\n", .{ snapshot.data().len, view.indexBytes(), view.exactCount(), view.subtreeCount(), count, hits * rounds, sorted_ns / count, indexed_ns / count }));
    return 0;
}

fn run(init: std.process.Init) !u8 {
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    const allocator = arena.allocator();

    var args_list: std.ArrayList([]const u8) = .empty;
    defer args_list.deinit(allocator);
    var iterator = init.minimal.args.iterate();
    defer iterator.deinit();
    _ = iterator.next();
    while (iterator.next()) |arg| try args_list.append(allocator, arg);

    if (args_list.items.len == 0) {
        try printUsage(init.io);
        return 2;
    }
    const command = args_list.items[0];
    if (std.mem.eql(u8, command, "--help") or std.mem.eql(u8, command, "-h") or std.mem.eql(u8, command, "help")) {
        try printUsage(init.io);
        return 0;
    }
    if (std.mem.eql(u8, command, "compile")) {
        return runCompile(init, allocator, args_list.items[1..]);
    }
    if (std.mem.eql(u8, command, "validate")) {
        return runValidate(init, allocator, args_list.items[1..]);
    }
    if (std.mem.eql(u8, command, "bench")) {
        return runBench(init, allocator, args_list.items[1..]);
    }
    return failUsage(init.io, "blocklistc: unknown command '{s}'\n", .{command});
}

pub fn main(init: std.process.Init) !void {
    const code = run(init) catch |err| blk: {
        try writeError(init.io, "blocklistc: error: {s}\n", .{@errorName(err)});
        break :blk @as(u8, 1);
    };
    if (code != 0) std.process.exit(code);
}
