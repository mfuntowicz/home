//! H0.BOARD: offline evidence contract, independent of the board and SDK.
const std = @import("std");
const testing = std.testing;

pub const Digest = [32]u8;
pub const prompt_lengths = [_]u32{ 64, 256, 512, 1024, 4096 };
pub const ceiling_absolute_tolerance = 1e-12;

pub const ProbeDigests = struct { host_sha256: Digest, skeleton_sha256: Digest };
pub const UnavailableRoute = struct { command: []const u8, error_message: []const u8 };

pub const BoardIdentity = struct {
    board_model: []const u8,
    kernel: []const u8,
    ubuntu: []const u8,
    firmware: []const u8,
    cdsp_image: []const u8,
    cdsp_version: []const u8,
    fastrpc_version: []const u8,
    sdk: []const u8,
    compiler: []const u8,
    q8: ProbeDigests,
    hmx: ProbeDigests,
    clocks: []const u8,
    power_policy: []const u8,
    thermal_state: []const u8,
    session_count: u32,
    thread_count: u32,
    effective_settings: []const u8,
    zig_revision: []const u8,
    llama_cpp_revision: []const u8,
};

pub const ExecutionProof = struct {
    linux_machine: []const u8,
    command: []const u8,
    exit_status: u32,
    output: []const u8,
    cdsp_target: []const u8,
    cdsp_arch: []const u8,
    cdsp_trace: []const u8,
    unavailable_routes: []const UnavailableRoute,
};

pub const ModelIdentity = struct {
    gguf: []const u8,
    revision: []const u8,
    size_bytes: u64,
    digest: Digest,
    digest_source: enum { file_sha256, xet_hash },
};

pub const ExternalObservation = struct {
    product: []const u8,
    context_capacity: u32,
    prefill_tokens_per_s: f64,
    decode_tokens_per_s: f64,
    prompt_length: ?u32,
    build: ?[]const u8,
    timing_method: ?[]const u8,
};

pub const Backend = enum { cpu, hvx, hmx };
pub const Placement = struct {
    mode: enum { forced, automatic },
    requested: Backend,
    selected: Backend,
    executed: Backend,
    execution_trace: []const u8,
    fallback_reason: ?[]const u8 = null,
};

/// Monotonic wall durations. Null is unrecorded; a measured zero repack is valid.
pub const Timings = struct {
    cold_load_ns: ?u64,
    repack_ns: ?u64,
    prefill_to_final_logits_ns: ?u64,
    token_one_sampling_ns: ?u64,
    decode_excluding_token_one_ns: ?u64,
};

/// One raw row per matched pair, excluding warmups. A zero digest is missing.
pub const RawPairs = struct {
    rows: u32,
    rows_sha256: Digest,
    randomized_order: []const u8,
    /// Both flags must be recorded, even for a fixed one-pair diagnostic.
    randomized: ?bool,
    interleaved: ?bool,
    /// Nonzero for randomized runs.
    order_seed: u64,
    /// Bit i is one for llama-first and zero for Zig-first in measured pair i.
    /// At most 64 pairs; unused high bits are zero.
    pair_order_bits: u64,
    temperatures: []const u8,
    timeouts: []const u8,
    failures_retained: ?bool,
    outliers: []const u8,
};

/// Null means not checked, distinct from checking and not finding the behavior.
pub const AccidentalChecks = struct {
    token_at_a_time_prefill: ?bool,
    all_token_vocabulary_projection: ?bool,
    repeated_repacking: ?bool,
    hidden_cpu_fallback: ?bool,
    synchronization_before_tuning: ?bool,
    actual_placement_verified: ?bool,
};

pub const Measurement = struct {
    source: union(enum) { local_capture: []const u8, external: ExternalObservation },
    model_file_sha256: Digest,
    prompt_ids_sha256: Digest,
    continuation_ids_sha256: Digest,
    primary: bool,
    warmup_count: u32,
    matched_pair_count: u32,
    raw_pairs: RawPairs,
    prefill_tokens: u32,
    /// Steps after token-one sampling, independent of the prefill length.
    decode_tokens: u32,
    timings: Timings,
    context_capacity: u32,
    microbatch: u32,
    tokens_per_graph: u32,
    tokens_per_matmul: u32,
    prompt_cache_hits: u32,
    output_logits: enum { last_token, all_tokens },
    graph_splits: u32,
    thread_count: u32,
    kv_type: []const u8,
    transfers: struct { behavior: []const u8, bytes_in: u64, bytes_out: u64 },
    placement: Placement,
    checks: AccidentalChecks,
};

pub const PromptResult = union(enum) {
    missing,
    unsupported: []const u8,
    measured: Measurement,
};

pub const MatchedPrompt = struct { zig: PromptResult, llama_cpp_cpu: PromptResult };

/// Record the pinned parser's effective values, not assumed numeric mode meanings.
pub const HexagonSettings = struct {
    GGML_HEXAGON_MM_SELECT: []const u8,
    GGML_HEXAGON_FA_SELECT: []const u8,
    GGML_HEXAGON_OPLOWER: []const u8,
    GGML_HEXAGON_RT_REPACK: []const u8,
    GGML_HEXAGON_MM_FWHT: []const u8,
};

pub const IsolationTrial = union(enum) {
    missing,
    unavailable: UnavailableRoute,
    run: struct {
        process_id: u64,
        settings: HexagonSettings,
        matrix: Placement,
        attention: Placement,
    },
};

pub const Isolation = struct {
    upstream_revision: []const u8,
    parser_evidence: []const u8,
    claims_upstream_execution: bool,
    hvx_hvx: IsolationTrial,
    matrix_only: IsolationTrial,
    attention_only: IsolationTrial,
};

/// Both fractions use the whole critical-path wall duration as denominator.
pub const Attribution = struct {
    count: u64,
    bytes: u64,
    wall_fraction: f64,
    removable_fraction: f64,
    speedup_ceiling: f64,
};

pub const Profile = struct {
    status: enum { separate_diagnostic, enabled_during_timing },
    method: []const u8,
    accounting: enum { disjoint_wall_time, summed_concurrent_spans },
    wall_ns: u64,
    overlap_ns: u64,
    gaps_ns: u64,
    projections_ffn: Attribution,
    attention: Attribution,
    convolution: Attribution,
    other_ops: Attribution,
    copies: Attribution,
    waits: Attribution,
};

pub const BoardEvidence = struct {
    board: BoardIdentity,
    execution: ExecutionProof,
    model: ModelIdentity,
    /// One row per prompt_lengths entry, in order, not context capacities.
    prompts: [prompt_lengths.len]MatchedPrompt,
    isolation: Isolation,
    profile: ?Profile,
    external: ExternalObservation,
};

pub const ValidationError = error{
    MissingBoardIdentity,
    InvalidExecution,
    MissingModelIdentity,
    UnmatchedModel,
    UnmatchedTokenIds,
    MissingTimingBoundary,
    WrongDecodeCount,
    MissingPrimaryComparison,
    InsufficientWarmups,
    InsufficientMatchedPairs,
    UnmatchedPairCount,
    MissingRawPairs,
    MismatchedRawRows,
    MissingRawPairDigest,
    MissingRandomizedOrder,
    NonRandomizedPairs,
    MissingPairOrder,
    MissingTemperatures,
    MissingTimeouts,
    MissingFailureRetention,
    MissingOutliers,
    MissingPromptLength,
    MissingRunSettings,
    WarmCacheNotAllowed,
    MissingPlacement,
    MissingAccidentalCheck,
    AccidentalBehaviorDetected,
    MissingIsolationRun,
    MissingProfile,
    OverlappingProfileFractions,
    InvalidCeiling,
    ExternalClaimLeaked,
    Unsupported,
};

pub fn validate(evidence: *const BoardEvidence) ValidationError!void {
    try validateBoard(&evidence.board, &evidence.execution);
    const model = &evidence.model;
    if (blank(model.gguf) or blank(model.revision) or model.size_bytes == 0 or
        model.digest_source != .file_sha256 or std.mem.allEqual(u8, &model.digest, 0))
        return error.MissingModelIdentity;

    // The published context capacity is not a measured prompt length.
    const external = &evidence.external;
    if (!std.mem.startsWith(u8, external.product, "GenieX") or external.context_capacity != 4096 or
        external.prefill_tokens_per_s != 3736 or external.decode_tokens_per_s != 30.8 or
        external.prompt_length != null or external.build != null or external.timing_method != null)
        return error.ExternalClaimLeaked;

    var any_pair = false;
    var primary_pair = false;
    for (&evidence.prompts, prompt_lengths) |*row, tokens| {
        // Validate both sides even when only one engine supports this length.
        const zig_result = try validatePrompt(&row.zig, tokens, evidence);
        const cpu_result = try validatePrompt(&row.llama_cpp_cpu, tokens, evidence);
        const cpu = cpu_result orelse continue;
        if (cpu.placement.executed != .cpu) return error.MissingPlacement;
        const zig = zig_result orelse continue;
        if (!std.mem.eql(u8, &zig.prompt_ids_sha256, &cpu.prompt_ids_sha256) or
            !std.mem.eql(u8, &zig.continuation_ids_sha256, &cpu.continuation_ids_sha256))
            return error.UnmatchedTokenIds;
        if (zig.matched_pair_count != cpu.matched_pair_count or zig.warmup_count != cpu.warmup_count)
            return error.UnmatchedPairCount;
        const zig_pairs = &zig.raw_pairs;
        const cpu_pairs = &cpu.raw_pairs;
        if (zig_pairs.randomized != cpu_pairs.randomized or zig_pairs.interleaved != cpu_pairs.interleaved or
            zig_pairs.order_seed != cpu_pairs.order_seed or zig_pairs.pair_order_bits != cpu_pairs.pair_order_bits)
            return error.MissingPairOrder;
        any_pair = true;
        if (tokens == 256) primary_pair = true;
    }
    if (!any_pair) return error.MissingPromptLength;
    if (!primary_pair) return error.MissingPrimaryComparison;

    try validateIsolation(&evidence.isolation);
    if (evidence.profile) |*profile| {
        try validateProfile(profile);
    } else return error.MissingProfile;
}

fn blank(text: []const u8) bool {
    return std.mem.trim(u8, text, " \t\r\n\x0b\x0c").len == 0;
}

fn validFailure(route: *const UnavailableRoute) bool {
    return !blank(route.command) and !blank(route.error_message);
}

fn validateBoard(board: *const BoardIdentity, execution: *const ExecutionProof) ValidationError!void {
    inline for (@typeInfo(BoardIdentity).@"struct".field_names) |name| {
        if (@FieldType(BoardIdentity, name) == []const u8) {
            if (blank(@field(board.*, name))) return error.MissingBoardIdentity;
        }
    }
    for ([_]*const ProbeDigests{ &board.q8, &board.hmx }) |probe| {
        if (std.mem.allEqual(u8, &probe.host_sha256, 0) or std.mem.allEqual(u8, &probe.skeleton_sha256, 0))
            return error.MissingBoardIdentity;
    }
    if (board.session_count == 0 or board.thread_count == 0) return error.MissingBoardIdentity;
    if (board.session_count != 1 or !std.mem.eql(u8, execution.linux_machine, "aarch64") or
        blank(execution.command) or execution.exit_status != 0 or blank(execution.output) or
        blank(execution.cdsp_target) or blank(execution.cdsp_arch) or blank(execution.cdsp_trace))
        return error.InvalidExecution;
    for (execution.unavailable_routes) |*route| {
        if (!validFailure(route) or std.mem.eql(u8, route.command, execution.command))
            return error.InvalidExecution;
    }
}

fn validatePrompt(result: *const PromptResult, tokens: u32, evidence: *const BoardEvidence) ValidationError!?*const Measurement {
    const m = switch (result.*) {
        .missing => return error.MissingPromptLength,
        .unsupported => |reason| {
            if (blank(reason)) return error.MissingPromptLength;
            return null;
        },
        .measured => |*measurement| measurement,
    };
    if (m.prefill_tokens != tokens) return error.MissingPromptLength;
    switch (m.source) {
        .external => return error.ExternalClaimLeaked,
        .local_capture => |capture| {
            if (blank(capture)) return error.InvalidExecution;
            if (std.mem.eql(u8, capture, evidence.external.product)) return error.ExternalClaimLeaked;
        },
    }
    if (!std.mem.eql(u8, &m.model_file_sha256, &evidence.model.digest)) return error.UnmatchedModel;
    if (std.mem.allEqual(u8, &m.prompt_ids_sha256, 0) or std.mem.allEqual(u8, &m.continuation_ids_sha256, 0))
        return error.UnmatchedTokenIds;

    if (m.decode_tokens != 128) return error.WrongDecodeCount;
    // Each phase needs its own duration; the sequential spans must fit the wall clock.
    var total_ns: u64 = 0;
    inline for (@typeInfo(Timings).@"struct".field_names) |name| {
        const ns = @field(m.timings, name) orelse return error.MissingTimingBoundary;
        if (ns == 0 and !std.mem.eql(u8, name, "repack_ns")) return error.MissingTimingBoundary;
        total_ns = std.math.add(u64, total_ns, ns) catch return error.MissingTimingBoundary;
    }
    if (m.primary != (tokens == 256)) return error.MissingPrimaryComparison;
    if (m.primary and m.warmup_count < 5) return error.InsufficientWarmups;
    if (m.primary and m.matched_pair_count < 30) return error.InsufficientMatchedPairs;
    try validateRawPairs(&m.raw_pairs, m.matched_pair_count, m.primary);

    // Graph splits and transfer byte counts may be zero. The logits policy is a required enum.
    if (m.context_capacity < m.prefill_tokens + m.decode_tokens or m.microbatch == 0 or
        m.tokens_per_graph == 0 or m.tokens_per_matmul == 0 or m.thread_count == 0 or
        blank(m.kv_type) or blank(m.transfers.behavior))
        return error.MissingRunSettings;
    if (m.prompt_cache_hits != 0) return error.WarmCacheNotAllowed;

    inline for (@typeInfo(AccidentalChecks).@"struct".field_names) |name| {
        if (@field(m.checks, name) == null) return error.MissingAccidentalCheck;
    }
    if (m.checks.token_at_a_time_prefill.? or m.checks.all_token_vocabulary_projection.? or
        m.checks.repeated_repacking.? or m.checks.hidden_cpu_fallback.? or
        !m.checks.synchronization_before_tuning.? or !m.checks.actual_placement_verified.?)
        return error.AccidentalBehaviorDetected;
    try validatePlacement(&m.placement);
    return m;
}

fn validateRawPairs(raw: *const RawPairs, count: u32, primary: bool) ValidationError!void {
    if (raw.rows == 0) return error.MissingRawPairs;
    if (raw.rows != count) return error.MismatchedRawRows;
    if (std.mem.allEqual(u8, &raw.rows_sha256, 0)) return error.MissingRawPairDigest;
    if (blank(raw.randomized_order)) return error.MissingRandomizedOrder;
    if (blank(raw.temperatures)) return error.MissingTemperatures;
    if (blank(raw.timeouts)) return error.MissingTimeouts;
    if (!(raw.failures_retained orelse false)) return error.MissingFailureRetention;
    if (blank(raw.outliers)) return error.MissingOutliers;

    const randomized = raw.randomized orelse return error.MissingPairOrder;
    const interleaved = raw.interleaved orelse return error.MissingPairOrder;
    if (raw.rows > 64) return error.MissingPairOrder;
    // With 1–64 rows the shift is always 0–63, including a full-width mask.
    const mask = @as(u64, std.math.maxInt(u64)) >> @intCast(64 - raw.rows);
    if (raw.pair_order_bits & ~mask != 0) return error.MissingPairOrder;

    if (randomized) {
        if (raw.order_seed == 0) return error.MissingPairOrder;
        if (!interleaved) return error.NonRandomizedPairs;
        if (raw.rows >= 2 and (raw.pair_order_bits == 0 or raw.pair_order_bits == mask))
            return error.NonRandomizedPairs;
    } else if (primary or raw.rows != 1 or interleaved or raw.order_seed != 0) {
        return error.NonRandomizedPairs;
    }
}

fn validatePlacement(p: *const Placement) ValidationError!void {
    if (blank(p.execution_trace)) return error.MissingPlacement;
    if (p.requested != p.selected or p.selected != p.executed) {
        if (p.mode == .forced or blank(p.fallback_reason orelse "")) return error.MissingPlacement;
    } else if (p.fallback_reason != null) return error.MissingPlacement;
}

fn validateIsolation(isolation: *const Isolation) ValidationError!void {
    if (blank(isolation.upstream_revision)) return error.MissingIsolationRun;
    const trials = [_]struct { result: *const IsolationTrial, matrix: Backend, attention: Backend }{
        .{ .result = &isolation.hvx_hvx, .matrix = .hvx, .attention = .hvx },
        .{ .result = &isolation.matrix_only, .matrix = .hmx, .attention = .hvx },
        .{ .result = &isolation.attention_only, .matrix = .hvx, .attention = .hmx },
    };
    for (&trials, 0..) |*entry, index| {
        const run = switch (entry.result.*) {
            .missing => return error.MissingIsolationRun,
            .unavailable => |*route| {
                if (!validFailure(route)) return error.MissingIsolationRun;
                if (isolation.claims_upstream_execution) return error.MissingPlacement;
                continue;
            },
            .run => |*record| record,
        };
        if (run.process_id == 0 or blank(isolation.parser_evidence)) return error.MissingIsolationRun;
        const settings = &run.settings;
        inline for (@typeInfo(HexagonSettings).@"struct".field_names) |name| {
            if (blank(@field(settings.*, name))) return error.MissingIsolationRun;
        }
        try validatePlacement(&run.matrix);
        try validatePlacement(&run.attention);
        if (run.matrix.executed != entry.matrix or run.attention.executed != entry.attention)
            return error.MissingIsolationRun;

        // Compare effective selectors, not assumptions about a parser revision's numeric codes.
        for (trials[0..index]) |*previous| {
            const other = switch (previous.result.*) {
                .run => |*record| record,
                else => continue,
            };
            const prior = &other.settings;
            if (run.process_id == other.process_id or
                std.mem.eql(u8, settings.GGML_HEXAGON_MM_SELECT, prior.GGML_HEXAGON_MM_SELECT) != (entry.matrix == previous.matrix) or
                std.mem.eql(u8, settings.GGML_HEXAGON_FA_SELECT, prior.GGML_HEXAGON_FA_SELECT) != (entry.attention == previous.attention) or
                !std.mem.eql(u8, settings.GGML_HEXAGON_OPLOWER, prior.GGML_HEXAGON_OPLOWER) or
                !std.mem.eql(u8, settings.GGML_HEXAGON_RT_REPACK, prior.GGML_HEXAGON_RT_REPACK) or
                !std.mem.eql(u8, settings.GGML_HEXAGON_MM_FWHT, prior.GGML_HEXAGON_MM_FWHT))
                return error.MissingIsolationRun;
        }
    }
}

fn validateProfile(profile: *const Profile) ValidationError!void {
    if (profile.status != .separate_diagnostic or blank(profile.method) or profile.wall_ns == 0)
        return error.MissingProfile;
    if (profile.accounting != .disjoint_wall_time or profile.gaps_ns > profile.wall_ns or
        profile.overlap_ns > profile.wall_ns - profile.gaps_ns)
        return error.OverlappingProfileFractions;

    // Gaps consume wall time; overlapping work must not be added a second time.
    var accounted = @as(f64, @floatFromInt(profile.gaps_ns)) / @as(f64, @floatFromInt(profile.wall_ns));
    for ([_]*const Attribution{
        &profile.projections_ffn, &profile.attention, &profile.convolution,
        &profile.other_ops,       &profile.copies,    &profile.waits,
    }) |part| {
        if (!(part.wall_fraction >= 0 and part.wall_fraction <= 1)) return error.OverlappingProfileFractions;
        accounted += part.wall_fraction;
        if (accounted > 1 + ceiling_absolute_tolerance) return error.OverlappingProfileFractions;

        const removable = part.removable_fraction;
        if (!(removable >= 0 and removable <= part.wall_fraction and removable < 1)) return error.InvalidCeiling;
        const expected = 1 / (1 - removable);
        if (!std.math.isFinite(part.speedup_ceiling) or @abs(part.speedup_ceiling - expected) > ceiling_absolute_tolerance)
            return error.InvalidCeiling;
    }
}

// Synthetic evidence only. The external observation is not a source of fixture timings.
const synthetic_file: Digest = @splat(0x51);
const failed_route: UnavailableRoute = .{ .command = "fixture-upstream --device", .error_message = "fixture device unavailable" };

fn placement(backend: Backend) Placement {
    return .{
        .mode = .forced,
        .requested = backend,
        .selected = backend,
        .executed = backend,
        .execution_trace = "fixture operator trace",
    };
}

const automatic_fallback: Placement = .{
    .mode = .automatic,
    .requested = .hmx,
    .selected = .cpu,
    .executed = .cpu,
    .execution_trace = "fixture CPU operator trace",
    .fallback_reason = "fixture HMX unavailable",
};

fn matched(tokens: u32, ids: u8) MatchedPrompt {
    const zig: Measurement = .{
        .source = .{ .local_capture = "fixture-zig" },
        .model_file_sha256 = synthetic_file,
        .prompt_ids_sha256 = @splat(ids),
        .continuation_ids_sha256 = @splat(0xc1),
        .primary = tokens == 256,
        .warmup_count = 5,
        .matched_pair_count = 30,
        .raw_pairs = .{
            .rows = 30,
            .rows_sha256 = @splat(0x80 + ids),
            .randomized_order = "fixture shuffled AB/BA order, seed 17",
            .randomized = true,
            .interleaved = true,
            .order_seed = 17,
            .pair_order_bits = 0x2659_a36d,
            .temperatures = "fixture per-pair readings, 40-43 C",
            .timeouts = "fixture 90 s deadline, none timed out",
            .failures_retained = true,
            .outliers = "fixture no outliers excluded",
        },
        .prefill_tokens = tokens,
        .decode_tokens = 128,
        .timings = .{
            .cold_load_ns = 120_000_000,
            .repack_ns = 5_000_000,
            .prefill_to_final_logits_ns = @as(u64, tokens) * 2_000_000,
            .token_one_sampling_ns = 500_000,
            .decode_excluding_token_one_ns = 6_400_000_000,
        },
        .context_capacity = 8192,
        .microbatch = 64,
        .tokens_per_graph = 64,
        .tokens_per_matmul = 64,
        .prompt_cache_hits = 0,
        .output_logits = .last_token,
        .graph_splits = 1,
        .thread_count = 4,
        .kv_type = "f16",
        .transfers = .{ .behavior = "CPU resident", .bytes_in = 0, .bytes_out = 0 },
        .placement = placement(.cpu),
        .checks = .{
            .token_at_a_time_prefill = false,
            .all_token_vocabulary_projection = false,
            .repeated_repacking = false,
            .hidden_cpu_fallback = false,
            .synchronization_before_tuning = true,
            .actual_placement_verified = true,
        },
    };
    var llama = zig;
    llama.source = .{ .local_capture = "fixture-llama-cpu" };
    llama.timings.repack_ns = 0;
    llama.timings.prefill_to_final_logits_ns = @as(u64, tokens) * 1_000_000;
    llama.timings.decode_excluding_token_one_ns = 5_120_000_000;
    return .{ .zig = .{ .measured = zig }, .llama_cpp_cpu = .{ .measured = llama } };
}

fn setPairCount(measurement: *Measurement, count: u32) void {
    measurement.matched_pair_count = count;
    measurement.raw_pairs.rows = count;
    if (count < 64) measurement.raw_pairs.pair_order_bits &= (@as(u64, 1) << @intCast(count)) - 1;
}

fn setDiagnosticPair(prompt: *MatchedPrompt, llama_first: bool) void {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        const measurement = &@field(prompt.*, engine).measured;
        setPairCount(measurement, 1);
        const raw = &measurement.raw_pairs;
        raw.randomized_order = if (llama_first) "fixture single BA pair" else "fixture single AB pair";
        raw.randomized = false;
        raw.interleaved = false;
        raw.order_seed = 0;
        raw.pair_order_bits = @intFromBool(llama_first);
    }
}

fn trial(process_id: u64, matrix: Backend, attention: Backend) IsolationTrial {
    return .{ .run = .{
        .process_id = process_id,
        .settings = .{
            .GGML_HEXAGON_MM_SELECT = @tagName(matrix),
            .GGML_HEXAGON_FA_SELECT = @tagName(attention),
            .GGML_HEXAGON_OPLOWER = "0",
            .GGML_HEXAGON_RT_REPACK = "1",
            .GGML_HEXAGON_MM_FWHT = "0",
        },
        .matrix = placement(matrix),
        .attention = placement(attention),
    } };
}

const clean: BoardEvidence = .{
    .board = .{
        .board_model = "fixture-board",
        .kernel = "fixture-kernel",
        .ubuntu = "fixture-ubuntu",
        .firmware = "fixture-firmware",
        .cdsp_image = "fixture-cdsp",
        .cdsp_version = "fixture-image-v1",
        .fastrpc_version = "fixture-rpc-v2",
        .sdk = "fixture-sdk-v3",
        .compiler = "fixture-compiler-v4",
        .q8 = .{ .host_sha256 = @splat(1), .skeleton_sha256 = @splat(2) },
        .hmx = .{ .host_sha256 = @splat(3), .skeleton_sha256 = @splat(4) },
        .clocks = "fixture fixed clocks",
        .power_policy = "fixture balanced",
        .thermal_state = "fixture nominal",
        .session_count = 1,
        .thread_count = 4,
        .effective_settings = "fixture uncached, CPU, diagnostics off",
        .zig_revision = "fixture-zig-rev-1",
        .llama_cpp_revision = "fixture-llama-rev-2",
    },
    .execution = .{
        .linux_machine = "aarch64",
        .command = "fixture-linux-probe",
        .exit_status = 0,
        .output = "fixture native result",
        .cdsp_target = "fixture-cdsp-target",
        .cdsp_arch = "fixture-hexagon-arch",
        .cdsp_trace = "fixture DSP-side report",
        .unavailable_routes = &.{.{ .command = "fixture-other-route", .error_message = "not installed" }},
    },
    .model = .{
        .gguf = "fixture.gguf",
        .revision = "fixture-model-rev-3",
        .size_bytes = 1_048_576,
        .digest = synthetic_file,
        .digest_source = .file_sha256,
    },
    .prompts = .{ matched(64, 1), matched(256, 2), matched(512, 3), matched(1024, 4), matched(4096, 5) },
    .isolation = .{
        .upstream_revision = "fixture-llama-rev-2",
        .parser_evidence = "fixture parser: hvx and hmx selectors",
        .claims_upstream_execution = true,
        .hvx_hvx = trial(101, .hvx, .hvx),
        .matrix_only = trial(102, .hmx, .hvx),
        .attention_only = trial(103, .hvx, .hmx),
    },
    .profile = .{
        .status = .separate_diagnostic,
        .method = "fixture critical-path trace, 256-token prefill",
        .accounting = .disjoint_wall_time,
        .wall_ns = 512_000_000,
        .overlap_ns = 8_000_000,
        .gaps_ns = 0,
        .projections_ffn = .{ .count = 32, .bytes = 4096, .wall_fraction = 0.5, .removable_fraction = 0.5, .speedup_ceiling = 2 },
        .attention = .{ .count = 8, .bytes = 2048, .wall_fraction = 0.25, .removable_fraction = 0.25, .speedup_ceiling = 1.3333333333333333 },
        .convolution = .{ .count = 4, .bytes = 1024, .wall_fraction = 0.0625, .removable_fraction = 0.0625, .speedup_ceiling = 1.0666666666666667 },
        .other_ops = .{ .count = 8, .bytes = 512, .wall_fraction = 0.0625, .removable_fraction = 0, .speedup_ceiling = 1 },
        .copies = .{ .count = 2, .bytes = 256, .wall_fraction = 0.0625, .removable_fraction = 0.03125, .speedup_ceiling = 1.032258064516129 },
        .waits = .{ .count = 2, .bytes = 0, .wall_fraction = 0.0625, .removable_fraction = 0, .speedup_ceiling = 1 },
    },
    .external = .{
        .product = "GenieX v0.13.0",
        .context_capacity = 4096,
        .prefill_tokens_per_s = 3736,
        .decode_tokens_per_s = 30.8,
        .prompt_length = null,
        .build = null,
        .timing_method = null,
    },
};

test "accept matched local prefill and decode with separate diagnostic and external evidence" {
    try validate(&clean);
}

test "reject missing board identity or unpinned CPU reference" {
    inline for (.{ "board_model", "kernel", "ubuntu", "firmware", "cdsp_image", "cdsp_version", "fastrpc_version", "sdk", "compiler", "clocks", "power_policy", "thermal_state", "effective_settings", "zig_revision", "llama_cpp_revision" }) |field| {
        var evidence = clean;
        @field(evidence.board, field) = "";
        try testing.expectError(error.MissingBoardIdentity, validate(&evidence));
    }
}

test "reject missing Q8 or HMX binary digests" {
    inline for (.{ "q8", "hmx" }) |probe| {
        inline for (.{ "host_sha256", "skeleton_sha256" }) |binary| {
            var evidence = clean;
            @field(@field(evidence.board, probe), binary) = @splat(0);
            try testing.expectError(error.MissingBoardIdentity, validate(&evidence));
        }
    }
}

test "reject multiple initial sessions" {
    var evidence = clean;
    evidence.board.session_count = 2;
    try testing.expectError(error.InvalidExecution, validate(&evidence));
}

test "reject failed native execution or missing cDSP proof" {
    var evidence = clean;
    evidence.execution.exit_status = 1;
    try testing.expectError(error.InvalidExecution, validate(&evidence));
    evidence.execution = clean.execution;
    evidence.execution.linux_machine = "x86_64";
    try testing.expectError(error.InvalidExecution, validate(&evidence));
    inline for (.{ "cdsp_target", "cdsp_arch", "cdsp_trace" }) |field| {
        evidence.execution = clean.execution;
        @field(evidence.execution, field) = "";
        try testing.expectError(error.InvalidExecution, validate(&evidence));
    }
}

test "reject an unpinned model or an Xet hash in place of the file digest" {
    var evidence = clean;
    evidence.model.revision = "";
    try testing.expectError(error.MissingModelIdentity, validate(&evidence));
    evidence.model = clean.model;
    evidence.model.size_bytes = 0;
    try testing.expectError(error.MissingModelIdentity, validate(&evidence));
    evidence.model = clean.model;
    evidence.model.digest_source = .xet_hash;
    try testing.expectError(error.MissingModelIdentity, validate(&evidence));
}

test "reject different model files even if both engines agree on the wrong file" {
    var evidence = clean;
    evidence.prompts[2].llama_cpp_cpu.measured.model_file_sha256[31] ^= 1;
    try testing.expectError(error.UnmatchedModel, validate(&evidence));
    evidence.prompts[2].zig.measured.model_file_sha256[31] ^= 1;
    try testing.expectError(error.UnmatchedModel, validate(&evidence));
}

test "reject different prompt or continuation token IDs" {
    inline for (.{ "prompt_ids_sha256", "continuation_ids_sha256" }) |field| {
        var evidence = clean;
        @field(evidence.prompts[3].zig.measured, field)[0] ^= 1;
        try testing.expectError(error.UnmatchedTokenIds, validate(&evidence));
    }
}

test "reject any missing timing boundary on either engine" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        inline for (.{ "cold_load_ns", "repack_ns", "prefill_to_final_logits_ns", "token_one_sampling_ns", "decode_excluding_token_one_ns" }) |field| {
            var evidence = clean;
            @field(@field(evidence.prompts[1], engine).measured.timings, field) = null;
            try testing.expectError(error.MissingTimingBoundary, validate(&evidence));
        }
    }
}

test "reject a one-step decode on either engine at every prompt length" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        for (0..prompt_lengths.len) |index| {
            var evidence = clean;
            @field(evidence.prompts[index], engine).measured.decode_tokens = 1;
            try testing.expectError(error.WrongDecodeCount, validate(&evidence));
        }
    }
}

test "reject matching decode counts other than 128" {
    for ([_]u32{ 1, 129 }) |count| {
        var evidence = clean;
        evidence.prompts[1].zig.measured.decode_tokens = count;
        evidence.prompts[1].llama_cpp_cpu.measured.decode_tokens = count;
        try testing.expectError(error.WrongDecodeCount, validate(&evidence));
    }
}

test "require both engines to mark the 256-token comparison primary" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        var evidence = clean;
        @field(evidence.prompts[1], engine).measured.primary = false;
        try testing.expectError(error.MissingPrimaryComparison, validate(&evidence));
    }
}

test "reject a missing primary or a different primary in place of 256 tokens" {
    var evidence = clean;
    evidence.prompts[1].zig.measured.primary = false;
    evidence.prompts[1].llama_cpp_cpu.measured.primary = false;
    try testing.expectError(error.MissingPrimaryComparison, validate(&evidence));
    evidence.prompts[2].zig.measured.primary = true;
    evidence.prompts[2].llama_cpp_cpu.measured.primary = true;
    try testing.expectError(error.MissingPrimaryComparison, validate(&evidence));
}

test "accept larger primary samples and smaller non-primary samples" {
    var evidence = clean;
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        const primary = &@field(evidence.prompts[1], engine).measured;
        primary.warmup_count = 6;
        setPairCount(primary, 31);
        const secondary = &@field(evidence.prompts[0], engine).measured;
        secondary.warmup_count = 1;
        setPairCount(secondary, 3);
    }
    try validate(&evidence);
}

test "accept an uncached randomized 30-pair primary with either fixed one-pair diagnostic order" {
    for ([_]bool{ false, true }) |llama_first| {
        var evidence = clean;
        setDiagnosticPair(&evidence.prompts[0], llama_first);
        try validate(&evidence);
    }
}

test "accept a randomized primary using the 64th pair order bit" {
    var evidence = clean;
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        const primary = &@field(evidence.prompts[1], engine).measured;
        setPairCount(primary, 64);
        primary.raw_pairs.pair_order_bits = 0x96a3_c8db_2659_a36d;
    }
    try validate(&evidence);
}

test "reject fewer than five primary warmups on either engine" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        var evidence = clean;
        @field(evidence.prompts[1], engine).measured.warmup_count = 4;
        try testing.expectError(error.InsufficientWarmups, validate(&evidence));
    }
}

test "reject fewer than thirty matched primary pairs even with complete rows" {
    var evidence = clean;
    setPairCount(&evidence.prompts[1].zig.measured, 29);
    setPairCount(&evidence.prompts[1].llama_cpp_cpu.measured, 29);
    try testing.expectError(error.InsufficientMatchedPairs, validate(&evidence));
}

test "reject different matched pair counts between engines" {
    for (0..prompt_lengths.len) |index| {
        var evidence = clean;
        setPairCount(&evidence.prompts[index].llama_cpp_cpu.measured, 31);
        try testing.expectError(error.UnmatchedPairCount, validate(&evidence));
    }
}

test "reject missing or mismatched raw rows on either engine" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        for (0..prompt_lengths.len) |index| {
            var evidence = clean;
            const measurement = &@field(evidence.prompts[index], engine).measured;
            measurement.raw_pairs.rows = 0;
            try testing.expectError(error.MissingRawPairs, validate(&evidence));
            measurement.raw_pairs.rows = measurement.matched_pair_count - 1;
            try testing.expectError(error.MismatchedRawRows, validate(&evidence));
        }
    }
}

test "reject an empty non-primary sample even when row counts agree" {
    var evidence = clean;
    setPairCount(&evidence.prompts[0].zig.measured, 0);
    setPairCount(&evidence.prompts[0].llama_cpp_cpu.measured, 0);
    try testing.expectError(error.MissingRawPairs, validate(&evidence));
}

test "reject missing raw pair digests" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        for (0..prompt_lengths.len) |index| {
            var evidence = clean;
            @field(evidence.prompts[index], engine).measured.raw_pairs.rows_sha256 = @splat(0);
            try testing.expectError(error.MissingRawPairDigest, validate(&evidence));
        }
    }
}

test "reject missing randomized order, temperatures, timeouts or outlier evidence" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        inline for (.{
            .{ "randomized_order", error.MissingRandomizedOrder },
            .{ "temperatures", error.MissingTemperatures },
            .{ "timeouts", error.MissingTimeouts },
            .{ "outliers", error.MissingOutliers },
        }) |entry| {
            for (0..prompt_lengths.len) |index| {
                var evidence = clean;
                @field(@field(evidence.prompts[index], engine).measured.raw_pairs, entry[0]) = "";
                try testing.expectError(entry[1], validate(&evidence));
            }
        }
    }
}

test "reject nonrandomized or noninterleaved primary pairs" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        inline for (.{ "randomized", "interleaved" }) |field| {
            var evidence = clean;
            @field(@field(evidence.prompts[1], engine).measured.raw_pairs, field) = false;
            try testing.expectError(error.NonRandomizedPairs, validate(&evidence));
        }
    }
}

test "reject missing randomization or interleaving flags at every prompt length" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        inline for (.{ "randomized", "interleaved" }) |field| {
            for (0..prompt_lengths.len) |index| {
                var evidence = clean;
                if (index == 0) setDiagnosticPair(&evidence.prompts[index], false);
                @field(@field(evidence.prompts[index], engine).measured.raw_pairs, field) = null;
                try testing.expectError(error.MissingPairOrder, validate(&evidence));
            }
        }
    }
}

test "reject randomized pairs without an order seed" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        for (0..prompt_lengths.len) |index| {
            var evidence = clean;
            @field(evidence.prompts[index], engine).measured.raw_pairs.order_seed = 0;
            try testing.expectError(error.MissingPairOrder, validate(&evidence));
        }
    }
}

test "reject more than 64 measured pairs" {
    var evidence = clean;
    setPairCount(&evidence.prompts[1].zig.measured, 65);
    setPairCount(&evidence.prompts[1].llama_cpp_cpu.measured, 65);
    try testing.expectError(error.MissingPairOrder, validate(&evidence));
}

test "reject pair order bits outside the measured rows" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        for (0..prompt_lengths.len) |index| {
            var evidence = clean;
            if (index == 0) setDiagnosticPair(&evidence.prompts[index], true);
            const raw = &@field(evidence.prompts[index], engine).measured.raw_pairs;
            raw.pair_order_bits |= @as(u64, 1) << @intCast(raw.rows);
            try testing.expectError(error.MissingPairOrder, validate(&evidence));
        }
    }
}

test "reject primary pairs run entirely in either order" {
    inline for (.{ .{ 30, 0x3fff_ffff }, .{ 64, std.math.maxInt(u64) } }) |sample| {
        for ([_]u64{ 0, sample[1] }) |bits| {
            var evidence = clean;
            inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
                const primary = &@field(evidence.prompts[1], engine).measured;
                setPairCount(primary, sample[0]);
                primary.raw_pairs.pair_order_bits = bits;
            }
            try testing.expectError(error.NonRandomizedPairs, validate(&evidence));
        }
    }
}

test "reject conflicting pair orders between engines" {
    var evidence = clean;
    evidence.prompts[1].llama_cpp_cpu.measured.raw_pairs.pair_order_bits ^= 1;
    try testing.expectError(error.MissingPairOrder, validate(&evidence));
}

test "reject dropped failures or missing retention evidence" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        for (0..prompt_lengths.len) |index| {
            for ([_]?bool{ false, null }) |retained| {
                var evidence = clean;
                @field(evidence.prompts[index], engine).measured.raw_pairs.failures_retained = retained;
                try testing.expectError(error.MissingFailureRetention, validate(&evidence));
            }
        }
    }
}

test "reject any missing prompt including 4096 despite adequate context capacity" {
    for (0..5) |index| {
        var evidence = clean;
        evidence.prompts[index].llama_cpp_cpu = .missing;
        try testing.expectError(error.MissingPromptLength, validate(&evidence));
    }
}

test "reject a shorter prompt labelled as 4096" {
    var evidence = clean;
    evidence.prompts[4] = evidence.prompts[3];
    try testing.expectError(error.MissingPromptLength, validate(&evidence));
}

test "accept explicitly unsupported 4096 with a reason" {
    var evidence = clean;
    evidence.prompts[4].zig = .{ .unsupported = "fixture context cannot fit 4096 plus decode" };
    try validate(&evidence);
}

test "reject unsupported 4096 without a reason" {
    var evidence = clean;
    evidence.prompts[4].zig = .{ .unsupported = "" };
    try testing.expectError(error.MissingPromptLength, validate(&evidence));
}

test "reject an entirely unsupported baseline" {
    var evidence = clean;
    for (&evidence.prompts) |*row| row.zig = .{ .unsupported = "fixture engine unavailable" };
    try testing.expectError(error.MissingPromptLength, validate(&evidence));
}

test "reject missing effective run settings" {
    inline for (.{ "context_capacity", "microbatch", "tokens_per_graph", "tokens_per_matmul", "thread_count" }) |field| {
        var evidence = clean;
        @field(evidence.prompts[0].zig.measured, field) = 0;
        try testing.expectError(error.MissingRunSettings, validate(&evidence));
    }
}

test "reject prompt cache hits on either engine at every prompt length" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        for (0..prompt_lengths.len) |index| {
            var evidence = clean;
            @field(evidence.prompts[index], engine).measured.prompt_cache_hits = 1;
            try testing.expectError(error.WarmCacheNotAllowed, validate(&evidence));
        }
    }
}

test "reject missing local execution trace or a non-CPU llama.cpp reference" {
    var evidence = clean;
    evidence.prompts[1].zig.measured.placement.execution_trace = "";
    try testing.expectError(error.MissingPlacement, validate(&evidence));
    evidence.prompts[1] = clean.prompts[1];
    evidence.prompts[1].llama_cpp_cpu.measured.placement = placement(.hvx);
    try testing.expectError(error.MissingPlacement, validate(&evidence));
}

test "accept automatic device fallback to CPU with a reason and execution trace" {
    var evidence = clean;
    evidence.prompts[1].zig.measured.placement = automatic_fallback;
    try validate(&evidence);
}

test "reject silent automatic device fallback to CPU" {
    var evidence = clean;
    const actual = &evidence.prompts[1].zig.measured.placement;
    actual.* = automatic_fallback;
    actual.fallback_reason = null;
    try testing.expectError(error.MissingPlacement, validate(&evidence));
    actual.fallback_reason = "";
    try testing.expectError(error.MissingPlacement, validate(&evidence));
}

test "reject automatic fallback without an execution trace" {
    var evidence = clean;
    evidence.prompts[1].zig.measured.placement = automatic_fallback;
    evidence.prompts[1].zig.measured.placement.execution_trace = "";
    try testing.expectError(error.MissingPlacement, validate(&evidence));
}

test "reject forced device fallback even with a reason and execution trace" {
    var evidence = clean;
    evidence.prompts[1].zig.measured.placement = automatic_fallback;
    evidence.prompts[1].zig.measured.placement.mode = .forced;
    try testing.expectError(error.MissingPlacement, validate(&evidence));
}

test "reject forced device execution that differs from selection" {
    var evidence = clean;
    const actual = &evidence.prompts[1].zig.measured.placement;
    actual.* = placement(.hmx);
    actual.executed = .cpu;
    actual.execution_trace = "fixture CPU operator trace";
    try testing.expectError(error.MissingPlacement, validate(&evidence));
    evidence.prompts[1] = clean.prompts[1];
    evidence.isolation.matrix_only.run.matrix.executed = .cpu;
    try testing.expectError(error.MissingPlacement, validate(&evidence));
}

fn expectUnsafeCheck(comptime field: []const u8, value: bool) !void {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        for (0..prompt_lengths.len) |index| {
            var evidence = clean;
            @field(@field(evidence.prompts[index], engine).measured.checks, field) = value;
            try testing.expectError(error.AccidentalBehaviorDetected, validate(&evidence));
        }
    }
}

test "reject token-at-a-time prefill, all-token projection, repeated repacking or hidden CPU fallback" {
    inline for (.{ "token_at_a_time_prefill", "all_token_vocabulary_projection", "repeated_repacking", "hidden_cpu_fallback" }) |field| {
        try expectUnsafeCheck(field, true);
    }
}

test "reject skipped synchronization before tuning on either engine" {
    try expectUnsafeCheck("synchronization_before_tuning", false);
}

test "reject unverified actual placement on either engine" {
    try expectUnsafeCheck("actual_placement_verified", false);
}

test "require all six accidental-behavior checks on both engines" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        inline for (.{
            "token_at_a_time_prefill",
            "all_token_vocabulary_projection",
            "repeated_repacking",
            "hidden_cpu_fallback",
            "synchronization_before_tuning",
            "actual_placement_verified",
        }) |field| {
            var evidence = clean;
            @field(@field(evidence.prompts[1], engine).measured.checks, field) = null;
            try testing.expectError(error.MissingAccidentalCheck, validate(&evidence));
        }
    }
}

test "require all three isolation trials" {
    inline for (.{ "hvx_hvx", "matrix_only", "attention_only" }) |field| {
        var evidence = clean;
        @field(evidence.isolation, field) = .missing;
        try testing.expectError(error.MissingIsolationRun, validate(&evidence));
    }
}

test "reject isolation trials sharing a process" {
    var evidence = clean;
    evidence.isolation.attention_only.run.process_id = evidence.isolation.matrix_only.run.process_id;
    try testing.expectError(error.MissingIsolationRun, validate(&evidence));
}

test "reject confounded matrix or attention isolation" {
    var evidence = clean;
    evidence.isolation.matrix_only = trial(102, .hmx, .hmx);
    try testing.expectError(error.MissingIsolationRun, validate(&evidence));
    evidence.isolation = clean.isolation;
    evidence.isolation.attention_only.run.settings.GGML_HEXAGON_RT_REPACK = "0";
    try testing.expectError(error.MissingIsolationRun, validate(&evidence));
}

test "reject missing effective Hexagon settings" {
    inline for (.{ "GGML_HEXAGON_MM_SELECT", "GGML_HEXAGON_FA_SELECT", "GGML_HEXAGON_OPLOWER", "GGML_HEXAGON_RT_REPACK", "GGML_HEXAGON_MM_FWHT" }) |field| {
        var evidence = clean;
        @field(evidence.isolation.hvx_hvx.run.settings, field) = "";
        try testing.expectError(error.MissingIsolationRun, validate(&evidence));
    }
}

test "reject isolation labels without executing-side placement" {
    var evidence = clean;
    evidence.isolation.attention_only.run.attention.execution_trace = "";
    try testing.expectError(error.MissingPlacement, validate(&evidence));
}

const unavailable: Isolation = .{
    .upstream_revision = "fixture-llama-rev-2",
    .parser_evidence = "",
    .claims_upstream_execution = false,
    .hvx_hvx = .{ .unavailable = failed_route },
    .matrix_only = .{ .unavailable = failed_route },
    .attention_only = .{ .unavailable = failed_route },
};

test "accept unavailable upstream with command and error while retaining local pairs" {
    var evidence = clean;
    evidence.isolation = unavailable;
    try validate(&evidence);
}

test "reject unavailable upstream without command or error" {
    inline for (.{ "command", "error_message" }) |field| {
        var evidence = clean;
        evidence.isolation = unavailable;
        @field(evidence.isolation.matrix_only.unavailable, field) = "";
        try testing.expectError(error.MissingIsolationRun, validate(&evidence));
    }
}

test "reject unverified upstream execution claims" {
    var evidence = clean;
    evidence.isolation = unavailable;
    evidence.isolation.claims_upstream_execution = true;
    try testing.expectError(error.MissingPlacement, validate(&evidence));
}

test "require a separate diagnostic profile and method" {
    var evidence = clean;
    evidence.profile = null;
    try testing.expectError(error.MissingProfile, validate(&evidence));
    evidence.profile = clean.profile;
    evidence.profile.?.method = "";
    try testing.expectError(error.MissingProfile, validate(&evidence));
    evidence.profile = clean.profile;
    evidence.profile.?.status = .enabled_during_timing;
    try testing.expectError(error.MissingProfile, validate(&evidence));
}

test "reject concurrent spans summed as wall time even when fractions sum to one" {
    var evidence = clean;
    evidence.profile.?.accounting = .summed_concurrent_spans;
    try testing.expectError(error.OverlappingProfileFractions, validate(&evidence));
}

test "reject disjoint fractions exceeding wall time" {
    var evidence = clean;
    evidence.profile.?.waits.wall_fraction = 0.125;
    try testing.expectError(error.OverlappingProfileFractions, validate(&evidence));
}

test "reject a ceiling inconsistent with one over one minus the removable fraction" {
    var evidence = clean;
    evidence.profile.?.projections_ffn.speedup_ceiling = 1.5;
    try testing.expectError(error.InvalidCeiling, validate(&evidence));
    evidence.profile = clean.profile;
    evidence.profile.?.copies.speedup_ceiling = 1.0666666666666667;
    try testing.expectError(error.InvalidCeiling, validate(&evidence));
}

test "reject a removable fraction larger than its disjoint cost" {
    var evidence = clean;
    evidence.profile.?.copies.removable_fraction = 0.5;
    evidence.profile.?.copies.speedup_ceiling = 2;
    try testing.expectError(error.InvalidCeiling, validate(&evidence));
}

test "reject the external GenieX 3736 prefill and 30.8 decode claim in either matched engine" {
    inline for (.{ "zig", "llama_cpp_cpu" }) |engine| {
        var evidence = clean;
        @field(evidence.prompts[4], engine).measured.source = .{ .external = evidence.external };
        try testing.expectError(error.ExternalClaimLeaked, validate(&evidence));
    }
}
