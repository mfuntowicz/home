//! One offline worker turn, with no listener or control connection.
const std = @import("std");
const ai = @import("ai");
const engine = @import("engine");
const omni = @import("omni");

const allocator = std.heap.smp_allocator;
const max_prompt_bytes = 16 * 1024;
const timeout_ms = 120_000;

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        std.debug.print("omni-infer: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn run(init: std.process.Init) !void {
    const io = init.io;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    var placement: omni.Placement = .cpu;
    var int8_prefill = false;
    var hexagon_sleep = false;
    var help = false;
    var tokens: ?u16 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help")) {
            help = true;
        } else if (std.mem.eql(u8, arg, "--hexagon") and placement == .cpu) {
            placement = .hexagon;
        } else if (std.mem.eql(u8, arg, "--hexagon-int8") and placement == .cpu) {
            placement = .hexagon;
            int8_prefill = true;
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
    if (hexagon_sleep and placement != .hexagon) return error.HexagonSleepRequiresHexagon;
    if (help) {
        return std.Io.File.stdout().writeStreamingAll(io,
            \\Usage: omni-infer [--hexagon | --hexagon-int8] [--hexagon-sleep] [--max-tokens N]
            \\Read one UTF-8 prompt from stdin. N is 1..4096 (default 128).
            \\Set HOME_LFM3_BACKBONE and HOME_LFM3_TOKENIZER (tokenizer.json).
            \\--hexagon-int8 uses W8A8 for eligible text prefill projections and
            \\FFNs in panels of 33..512 live rows (8 MiB VTCM). Decode stays FP16.
            \\--hexagon-sleep forces ordinary timer sleeps instead of io_uring
            \\timed waits. Requires either Hexagon mode.
            \\Optional with either Hexagon mode: HOME_LFM3_BACKBONE_HMX.
            \\
        );
    }

    const backbone = init.environ_map.get("HOME_LFM3_BACKBONE") orelse return error.MissingBackbone;
    const tokenizer_path = init.environ_map.get("HOME_LFM3_TOKENIZER") orelse return error.MissingTokenizer;
    if (backbone.len == 0 or tokenizer_path.len == 0) return error.InvalidConfig;
    const packed_path = init.environ_map.get("HOME_LFM3_BACKBONE_HMX");
    if (packed_path) |path| {
        if (placement != .hexagon or path.len == 0) return error.InvalidConfig;
    }
    const options = try pinnedBackbone(io, backbone);

    var input: [max_prompt_bytes + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &input);
    var reader = std.Io.File.stdin().readerStreaming(io, &.{});
    const n = try reader.interface.readSliceShort(&input);
    if (n > max_prompt_bytes) return error.OversizedPrompt;
    const prompt = std.mem.trim(u8, input[0..n], "\r\n");
    if (prompt.len == 0 or !std.unicode.utf8ValidateSlice(prompt)) return error.InvalidRequest;

    var models = try omni.Models.init(allocator, io, .{
        .placement = placement,
        .int8_prefill = int8_prefill,
        .hexagon_sleep = hexagon_sleep,
        .backbone = .{ .path = backbone, .packed_path = packed_path, .options = options },
        .timeout_ms = timeout_ms,
    });
    var completion = complete(io, &models, tokenizer_path, prompt, tokens orelse 128) catch |err| {
        try models.deinit();
        return err;
    };
    defer completion.deinit(allocator);
    try models.deinit();
    try std.Io.File.stdout().writeStreamingAll(io, completion.content);
}

// Size selects a candidate, never authorizes it. The GGUF loader hashes the
// opened file against that pin, independently of its local filename.
fn pinnedBackbone(io: std.Io, path: []const u8) !engine.gguf.LoadOptions {
    const pins = try engine.manifest.validate(@embedFile("g0_manifest"));
    const stat = try std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false });
    if (stat.kind != .file) return error.NotRegularFile;
    for ([_]engine.manifest.Asset{ pins.q4_0.backbone, pins.q8_0.backbone }) |pin| {
        if (stat.size == pin.size_bytes) return .{ .expected_size = pin.size_bytes, .expected_sha256 = pin.sha256 };
    }
    return error.FileMismatch;
}

fn complete(io: std.Io, models: *omni.Models, tokenizer_path: []const u8, prompt: []const u8, max_tokens: u16) !ai.Completion {
    var pool: engine.threadpool.Pool = undefined;
    try pool.initConfig(io, .{ .threads = 4, .placement = .highest_capacity });
    defer pool.deinit();
    var generator = try omni.Generator.init(allocator, io, models, tokenizer_path, .{ .pool = &pool }, 4096 + @as(usize, max_tokens));
    defer generator.deinit();
    const port = generator.native();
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
    return inference.complete(allocator, .{ .user_prompt = prompt });
}
