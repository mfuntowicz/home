//! Offline one-shot inference, private resident chat and the `homed agent`
//! terminal. None of these modes connects to controller IPC.
const std = @import("std");
const ai = @import("ai");
const engine = @import("engine");
const omni = @import("omni");

const allocator = std.heap.smp_allocator;
const max_prompt_bytes = omni.chat.max_prompt_bytes;
const timeout_ms = 120_000;

pub fn main(init: std.process.Init) u8 {
    var args = init.minimal.args.iterate();
    _ = args.skip();
    var rest = args;
    const chat = std.mem.eql(u8, rest.next() orelse "", "--chat");
    var client_args = if (chat) rest else args;
    if (std.mem.eql(u8, client_args.next() orelse "", "--connect") and client_args.next() == null) {
        omni.connect.run(init.io, omni.service.socket_path) catch |err| {
            std.debug.print("homed agent: cannot attach to homed-assistant.service ({s})\n", .{@errorName(err)});
            return 1;
        };
        return 0;
    }
    run(init, if (chat) &rest else &args, chat) catch |err| {
        const command = if (chat) "homed agent" else "omni-infer";
        std.debug.print("{s}: {s}\n", .{ command, @errorName(err) });
        if (chat) switch (err) {
            error.FileNotFound,
            error.MissingBackbone,
            error.MissingTokenizer,
            error.FileMismatch,
            error.ModelMismatch,
            => std.debug.print("Check HOME_LFM3_BACKBONE and HOME_LFM3_TOKENIZER (pinned local LFM3-Omni files).\n", .{}),
            error.InvalidArgument,
            error.MissingTokenLimit,
            error.InvalidTokenLimit,
            error.HexagonSleepRequiresHexagon,
            => std.debug.print("Try 'homed agent --help'.\n", .{}),
            else => {},
        };
        return 1;
    };
    return 0;
}

const Mode = enum { cpu, hexagon, hexagon_int8 };

fn run(init: std.process.Init, args: *std.process.Args.Iterator, chat: bool) !void {
    const io = init.io;
    var requested: ?Mode = null;
    var serve = false;
    var hexagon_sleep = false;
    var help = false;
    var tokens: ?u16 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            help = true;
        } else if (!chat and std.mem.eql(u8, arg, "--serve") and !serve) {
            serve = true;
        } else if (chat and std.mem.eql(u8, arg, "--cpu") and requested == null) {
            requested = .cpu;
        } else if (std.mem.eql(u8, arg, "--hexagon") and requested == null) {
            requested = .hexagon;
        } else if (std.mem.eql(u8, arg, "--hexagon-int8") and requested == null) {
            requested = .hexagon_int8;
        } else if (std.mem.eql(u8, arg, "--hexagon-sleep")) {
            if (hexagon_sleep) return error.DuplicateHexagonSleep;
            hexagon_sleep = true;
        } else if (std.mem.eql(u8, arg, "--max-tokens") and tokens == null) {
            const value = args.next() orelse return error.MissingTokenLimit;
            const limit = std.fmt.parseInt(u16, value, 10) catch return error.InvalidTokenLimit;
            if (limit == 0 or limit > 4096) return error.InvalidTokenLimit;
            tokens = limit;
        } else return error.InvalidArgument;
    }
    const mode: Mode = requested orelse if (chat or serve) .hexagon_int8 else .cpu;
    if (serve and mode != .hexagon_int8) return error.InvalidArgument;
    if (hexagon_sleep and mode == .cpu) return error.HexagonSleepRequiresHexagon;
    if (help) {
        const usage = if (chat)
            \\Usage: homed agent [--cpu | --hexagon | --hexagon-int8] [--hexagon-sleep] [--max-tokens N]
            \\       homed agent --connect [--privileged]
            \\Use homed agent --connect for local home tools, read-only unless --privileged.
            \\Privileged changes require review and a single-use confirmation on a local terminal.
            \\Chat locally with LFM3-Omni-2B. Default: --hexagon-int8.
            \\Use --hexagon for FP16 prefill or --cpu for CPU-only chat.
            \\Standalone chat and omni-infer --connect have no tools or device access. No CPU fallback.
            \\One prompt per line. /help, /clear, /exit or Ctrl+D. History stays in memory.
            \\The default store is $XDG_DATA_HOME/home/ai-models/lfm3-omni (usually
            \\~/.local/share/home/ai-models/lfm3-omni): Q4_0 backbone and base/tokenizer.json.
            \\Override with HOME_LFM3_BACKBONE (Q4_0 or Q8_0) and HOME_LFM3_TOKENIZER.
            \\
        else
            \\Usage: omni-infer [--hexagon | --hexagon-int8] [--hexagon-sleep] [--max-tokens N]
            \\       omni-infer --serve --hexagon-int8 [--max-tokens N]
            \\       omni-infer --connect
            \\--serve runs the supervised Hexagon assistant; --connect attaches to its local terminal.
            \\Without either option, read one UTF-8 prompt from stdin.
            \\Set HOME_LFM3_BACKBONE and HOME_LFM3_TOKENIZER (tokenizer.json).
            \\
        ;
        try std.Io.File.stdout().writeStreamingAll(io, usage);
        return std.Io.File.stdout().writeStreamingAll(io,
            \\--max-tokens N limits each reply to 1..4096 tokens (default 128).
            \\--hexagon-int8 uses W8A8 for eligible text prefill projections and
            \\FFNs in panels of 33..512 live rows (8 MiB VTCM). Decode stays FP16.
            \\--hexagon-sleep forces ordinary timer sleeps instead of io_uring
            \\timed waits. Requires either Hexagon mode.
            \\Optional with either Hexagon mode: HOME_LFM3_BACKBONE_HMX.
            \\
        );
    }

    const runtime_dir = if (serve) blk: {
        const dir = init.environ_map.get("RUNTIME_DIRECTORY") orelse return error.MissingRuntimeDirectory;
        if (!std.fs.path.isAbsolute(dir) or init.environ_map.get("NOTIFY_SOCKET") == null)
            return error.InvalidConfig;
        const stat = try std.Io.Dir.cwd().statFile(io, dir, .{ .follow_symlinks = false });
        if (stat.kind != .directory or stat.permissions.toMode() & 0o027 != 0) return error.UnsafeRuntimeDirectory;
        break :blk dir;
    } else null;
    const pins = try engine.manifest.validate(@embedFile("g0_manifest"));
    const backbone = init.environ_map.get("HOME_LFM3_BACKBONE") orelse
        if (chat) try modelPath(init, "backbone", pins.q4_0.backbone.name) else return error.MissingBackbone;
    const tokenizer_path = init.environ_map.get("HOME_LFM3_TOKENIZER") orelse
        if (chat) try modelPath(init, "base", pins.base.tokenizer.name) else return error.MissingTokenizer;
    if (backbone.len == 0 or tokenizer_path.len == 0) return error.InvalidConfig;
    const packed_path = init.environ_map.get("HOME_LFM3_BACKBONE_HMX");
    if (packed_path) |path| {
        if (mode == .cpu or path.len == 0) return error.InvalidConfig;
    }
    const options = try pinnedBackbone(io, backbone, &pins);

    var input: [max_prompt_bytes + 2]u8 = undefined;
    defer std.crypto.secureZero(u8, &input);
    const prompt = if (chat or serve) null else try readPrompt(io, &input);
    const interactive = chat and try std.Io.File.stdin().isTty(io) and try std.Io.File.stdout().isTty(io);
    if (interactive) try std.Io.File.stderr().writeStreamingAll(io, "Loading local LFM3-Omni…\n");

    var models = try engine.lfm3.Models.init(allocator, io, .{
        .placement = if (mode == .cpu) .cpu else .hexagon,
        .int8_prefill = mode == .hexagon_int8,
        .hexagon_sleep = hexagon_sleep,
        .backbone = .{ .path = backbone, .packed_path = packed_path, .options = options },
        .timeout_ms = timeout_ms,
    });
    var completion = complete(io, &models, tokenizer_path, prompt, tokens orelse 128, &input, interactive, runtime_dir) catch |err| {
        try models.deinit();
        return err;
    };
    defer if (completion) |*answer| answer.deinit(allocator);
    try models.deinit();
    if (completion) |answer| try std.Io.File.stdout().writeStreamingAll(io, answer.content);
}

fn readPrompt(io: std.Io, input: []u8) ![]const u8 {
    var reader = std.Io.File.stdin().readerStreaming(io, &.{});
    const n = try reader.interface.readSliceShort(input[0 .. max_prompt_bytes + 1]);
    if (n > max_prompt_bytes) return error.OversizedPrompt;
    const prompt = std.mem.trim(u8, input[0..n], "\r\n");
    if (prompt.len == 0 or !std.unicode.utf8ValidateSlice(prompt)) return error.InvalidRequest;
    return prompt;
}

fn modelPath(init: std.process.Init, subdir: []const u8, name: []const u8) ![]const u8 {
    const arena = init.arena.allocator();
    const xdg = init.environ_map.get("XDG_DATA_HOME") orelse "";
    const root = if (std.fs.path.isAbsolute(xdg)) xdg else blk: {
        const home = init.environ_map.get("HOME") orelse return error.MissingBackbone;
        if (!std.fs.path.isAbsolute(home)) return error.InvalidConfig;
        break :blk try std.fs.path.join(arena, &.{ home, ".local", "share" });
    };
    return std.fs.path.join(arena, &.{ root, "home", "ai-models", "lfm3-omni", subdir, name });
}

// Size selects a candidate, never authorizes it. The GGUF loader hashes the
// opened file against that pin, independently of its local filename.
fn pinnedBackbone(io: std.Io, path: []const u8, pins: *const engine.manifest.Report) !engine.gguf.LoadOptions {
    const stat = try std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false });
    if (stat.kind != .file) return error.NotRegularFile;
    for ([_]engine.manifest.Asset{ pins.q4_0.backbone, pins.q8_0.backbone }) |pin| {
        if (stat.size == pin.size_bytes) return .{ .expected_size = pin.size_bytes, .expected_sha256 = pin.sha256 };
    }
    return error.FileMismatch;
}

fn complete(
    io: std.Io,
    models: *engine.lfm3.Models,
    tokenizer_path: []const u8,
    prompt: ?[]const u8,
    max_tokens: u16,
    input: []u8,
    interactive: bool,
    runtime_dir: ?[]const u8,
) !?ai.Completion {
    var pool: engine.threadpool.Pool = undefined;
    try pool.initConfig(io, .{ .threads = 4, .placement = .highest_capacity });
    defer pool.deinit();
    var generator = try engine.lfm3.Generator.init(allocator, io, models, tokenizer_path, .{ .pool = &pool }, 4096 + @as(usize, max_tokens));
    defer generator.deinit();
    var adapter: omni.Adapter = .{ .generator = &generator };
    const port = adapter.native();
    var inference = try ai.Inference.init(allocator, .{
        .model_id = "lfm3-omni-2b",
        .requested_backend = port.backend,
        .endpoint = "",
        .max_queue = 1,
        .request_timeout_ms = timeout_ms,
        .stall_timeout_ms = timeout_ms,
        .max_prompt_bytes = max_prompt_bytes,
        .max_output_tokens = max_tokens,
        .max_response_bytes = 64 * 1024,
    }, .{ .native = port });
    defer inference.deinit();
    try inference.start();
    defer inference.stop();
    if (prompt) |line| return try inference.complete(allocator, .{ .user_prompt = line });

    var chat: omni.Chat = .{ .adapter = &adapter, .inference = &inference };
    if (runtime_dir) |dir| {
        try warmup(&inference, models);
        try omni.service.run(io, dir, &chat);
        return null;
    }
    var reader = std.Io.File.stdin().readerStreaming(io, input);
    var output_buffer: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &output_buffer);
    var stdout = std.Io.File.stdout().writerStreaming(io, &output_buffer);
    var stderr = std.Io.File.stderr().writerStreaming(io, &.{});
    const backend = if (models.device) |*device|
        if (device.int8_prefill) "Hexagon INT8 prefill" else "Hexagon FP16 prefill"
    else
        "CPU";
    try omni.chat.run(&reader.interface, &stdout.interface, &stderr.interface, interactive, backend, &chat);
    return null;
}

// Exercise a real INT8 panel, not just model registration or a CPU-only
// short prompt. This turn is never retained in a client's conversation.
fn warmup(inference: *ai.Inference, models: *engine.lfm3.Models) !void {
    const device = if (models.device) |*device| device else return error.NoHexagonWork;
    const before = device.int8_commands;
    var answer = try inference.complete(allocator, .{
        .user_prompt = "This is a local startup test. Confirm that you can read this sentence. " ++
            "Do not repeat the sentence, explain the test, or provide any additional information. Reply only with OK.",
        .max_output_tokens = 2,
    });
    defer answer.deinit(allocator);
    if (answer.backend != .home_hexagon or answer.fallback != .none or device.int8_commands == before)
        return error.NoHexagonWork;
}
