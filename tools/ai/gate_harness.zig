//! Portable, test-only Hexagon gate contracts.
const std = @import("std");
const testing = std.testing;

/// hexagon-abi.bin v1: fields in declaration order, without padding. Integers
/// and IEEE 754 binary64 values are little-endian; each bool is one byte (0/1).
pub const Descriptor = struct {
    format_version: u32 = 1,
    q8_wire_version: u32 = 4,
    q8_request_bytes: u32 = 28,
    q8_reply_bytes: u32 = 16,
    hmx_prefill_wire_version: u32 = 1,
    hmx_prefill_request_bytes: u32 = 24,
    hmx_prefill_reply_bytes: u32 = 116,
    hmx_tile_bytes: u32 = 2048,
    q8_native_block_bytes: u32 = 36,
    q8_native_max_tokens: u32 = 16,
    q8_native_max_input_bytes: u32 = 4 << 20,
    q8_max_cache_bytes: u64 = 3 << 30,
    alignment_bytes: u32 = 128,
    page_bytes: u32 = 4096,
    group_size: u32 = 2048,
    max_dimension: u32 = 8192,
    max_prefill_tokens: u32 = 4096,
    default_timeout_ms: u32 = 5000,
    max_threads: u32 = 4,
    vtcm_scratch_limit_bytes: u32 = 8 << 20,
    output_aliasing_forbidden: bool = true,
    disjoint_operands_required: bool = true,
    full_mask: bool = true,
    sliding_mask: bool = true,
    sliding_width: u32 = 256,
    fp32_dot_atol: f64 = 1e-5,
    fp32_dot_rtol: f64 = 1e-4,
    min_cosine: f64 = 0.999,
    max_relative_l2: f64 = 0.02,
    max_perplexity_increase: f64 = 0.01,
    min_promotion_median_gain: f64 = 0.05,
    paired_95_lower_bound_exclusive: f64 = 0,
    max_p95_regression: f64 = 0.05,
    max_decode_regression: f64 = 0.05,

    pub const Encoded = [164]u8;
    pub const Error = error{ InvalidDescriptor, Unsupported };

    pub fn fromGolden(bytes: []const u8) Error!Descriptor {
        if (bytes.len != @sizeOf(Encoded)) return error.InvalidDescriptor;

        var result: Descriptor = undefined;
        comptime var offset: usize = 0;
        inline for (@typeInfo(Descriptor).@"struct".field_names) |name| {
            const T = @FieldType(Descriptor, name);
            const field = bytes[offset..][0..@sizeOf(T)];
            @field(result, name) = switch (T) {
                bool => switch (field[0]) {
                    0 => false,
                    1 => true,
                    else => return error.InvalidDescriptor,
                },
                f64 => @bitCast(std.mem.readInt(u64, field, .little)),
                else => std.mem.readInt(T, field, .little),
            };
            offset += @sizeOf(T);
        }
        return result;
    }

    pub fn encode(self: Descriptor) Error!Encoded {
        var bytes: Encoded = undefined;
        comptime var offset: usize = 0;
        inline for (@typeInfo(Descriptor).@"struct".field_names) |name| {
            const value = @field(self, name);
            const T = @TypeOf(value);
            const field = bytes[offset..][0..@sizeOf(T)];
            switch (T) {
                bool => field[0] = @intFromBool(value),
                f64 => std.mem.writeInt(u64, field, @bitCast(value), .little),
                else => std.mem.writeInt(T, field, value, .little),
            }
            offset += @sizeOf(T);
        }
        comptime std.debug.assert(offset == @sizeOf(Encoded));
        return bytes;
    }
};

pub const Phase = enum { prefill, decode };
pub const Backend = enum { cpu, hvx, hmx };
pub const Sequence = struct { epoch: u64, generation: u64 };
pub const Digest = [32]u8;

pub const Manifest = struct {
    phase: Phase,
    token_count: u32,
    input_sha256: Digest,
    output_sha256: Digest,
    forced_backend: ?Backend,
};

pub const Sample = struct {
    id: u64,
    phase: Phase,
    token_count: u32,
    input_sha256: Digest,
    output_sha256: Digest,
    sequence: Sequence,
    selected: Backend,
    executed: Backend,
    fell_back: bool,
    async_invoke: bool,
    completion_fence: bool,
    elapsed_ns: u64,
};

pub const ValidationError = error{
    HashMismatch,
    DuplicateSample,
    WrongTokenCount,
    StaleSequence,
    ForbiddenFallback,
    MissingCompletionFence,
    MixedPhase,
    Unsupported,
};

pub fn validateSamples(manifest: *const Manifest, current: Sequence, samples: []const Sample) ValidationError!void {
    var highest_id: u64 = 0;
    for (samples, 0..) |*sample, i| {
        if (sample.phase != manifest.phase) return error.MixedPhase;
        if (sample.sequence.epoch != current.epoch or sample.sequence.generation != current.generation)
            return error.StaleSequence;
        if (sample.token_count != manifest.token_count) return error.WrongTokenCount;
        if (!std.mem.eql(u8, &sample.input_sha256, &manifest.input_sha256) or
            !std.mem.eql(u8, &sample.output_sha256, &manifest.output_sha256))
            return error.HashMismatch;

        // Increasing IDs need no scan; out-of-order IDs are valid if unique.
        if (sample.id > highest_id) {
            highest_id = sample.id;
        } else {
            for (samples[0..i]) |*previous| {
                if (previous.id == sample.id) return error.DuplicateSample;
            }
        }

        if (manifest.forced_backend) |forced| {
            if (sample.selected != forced or sample.executed != forced or sample.fell_back)
                return error.ForbiddenFallback;
        }
        if (sample.async_invoke and !sample.completion_fence) return error.MissingCompletionFence;
    }
}

test "ABI golden bytes match the frozen Hexagon descriptor" {
    var buf: [@sizeOf(Descriptor.Encoded) + 1]u8 = undefined;
    const bytes = try std.Io.Dir.cwd().readFile(testing.io, "tests/fixtures/hexagon-abi.bin", &buf);
    try testing.expectEqual(@sizeOf(Descriptor.Encoded), bytes.len);
    const expected: Descriptor = .{};
    try testing.expectEqualDeep(expected, try Descriptor.fromGolden(bytes));
    const encoded = try expected.encode();
    try testing.expectEqualSlices(u8, bytes, &encoded);
}

// Pin independently computed digests; only the synthetic rows hash the labels.
fn pin(comptime hex: *const [64]u8) Digest {
    var result: Digest = undefined;
    _ = std.fmt.hexToBytes(&result, hex) catch @compileError("invalid fixture digest");
    return result;
}

const prefill_manifest: Manifest = .{
    .phase = .prefill,
    .token_count = 128,
    .input_sha256 = pin("75ccbab0263fd058095c4e8fd76736f047f7a779dc8765dfc3029ca1b973dc71"),
    .output_sha256 = pin("eb459cb026fde02b2d956ebd168728d185fecd895f9ca43e0eabf37e51861475"),
    .forced_backend = .hmx,
};
const decode_manifest: Manifest = .{
    .phase = .decode,
    .token_count = 1,
    .input_sha256 = pin("ebbc74b7b09b69726d82eb1d132ca1233a8f6e312a86652be171e2b08bd803b5"),
    .output_sha256 = pin("fa4976d61016f0b4125af8647aa0c6d9ebe0d7d093530a25d14cc423686c0849"),
    .forced_backend = .hvx,
};
const current_sequence: Sequence = .{ .epoch = 11, .generation = 7 };

fn sampleSet(phase: Phase) [3]Sample {
    const prefill = phase == .prefill;
    const backend: Backend = if (prefill) .hmx else .hvx;
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var input: Digest = undefined;
    var output: Digest = undefined;
    Sha256.hash(if (prefill) "synthetic-prefill-in" else "synthetic-decode-in", &input, .{});
    Sha256.hash(if (prefill) "synthetic-prefill-out" else "synthetic-decode-out", &output, .{});
    var rows: [3]Sample = undefined;
    for (&rows, 0..) |*row, i| {
        row.* = .{
            .id = i + 1,
            .phase = phase,
            .token_count = if (prefill) 128 else 1,
            .input_sha256 = input,
            .output_sha256 = output,
            .sequence = current_sequence,
            .selected = backend,
            .executed = backend,
            .fell_back = false,
            .async_invoke = !prefill,
            .completion_fence = !prefill,
            .elapsed_ns = 1000 + i,
        };
    }
    return rows;
}

test "accept clean synchronous prefill samples" {
    const rows = sampleSet(.prefill);
    try validateSamples(&prefill_manifest, current_sequence, &rows);
}

test "accept clean fenced asynchronous decode samples" {
    const rows = sampleSet(.decode);
    try validateSamples(&decode_manifest, current_sequence, &rows);
}

test "reject a mismatched input SHA-256" {
    var rows = sampleSet(.prefill);
    rows[1].input_sha256[31] ^= 1;
    try testing.expectError(error.HashMismatch, validateSamples(&prefill_manifest, current_sequence, &rows));
}

test "reject a mismatched output SHA-256" {
    var rows = sampleSet(.decode);
    rows[2].output_sha256[0] ^= 1;
    try testing.expectError(error.HashMismatch, validateSamples(&decode_manifest, current_sequence, &rows));
}

test "reject a repeated sample ID" {
    var rows = sampleSet(.prefill);
    rows[2].id = rows[0].id;
    try testing.expectError(error.DuplicateSample, validateSamples(&prefill_manifest, current_sequence, &rows));
}

test "reject a token count different from the manifest" {
    var rows = sampleSet(.prefill);
    rows[1].token_count -= 1;
    try testing.expectError(error.WrongTokenCount, validateSamples(&prefill_manifest, current_sequence, &rows));
}

test "reject a stale sequence epoch" {
    var rows = sampleSet(.prefill);
    rows[2].sequence.epoch -= 1;
    try testing.expectError(error.StaleSequence, validateSamples(&prefill_manifest, current_sequence, &rows));
}

test "reject a mismatched sequence generation" {
    var rows = sampleSet(.decode);
    rows[1].sequence.generation += 1;
    try testing.expectError(error.StaleSequence, validateSamples(&decode_manifest, current_sequence, &rows));
}

test "reject execution on a different forced backend" {
    var rows = sampleSet(.prefill);
    rows[1].executed = .cpu;
    try testing.expectError(error.ForbiddenFallback, validateSamples(&prefill_manifest, current_sequence, &rows));
}

test "reject a recorded fallback even when the forced backend executed" {
    var rows = sampleSet(.decode);
    rows[2].fell_back = true;
    try testing.expectError(error.ForbiddenFallback, validateSamples(&decode_manifest, current_sequence, &rows));
}

test "reject asynchronous timing without a completion fence" {
    var rows = sampleSet(.decode);
    rows[1].completion_fence = false;
    try testing.expectError(error.MissingCompletionFence, validateSamples(&decode_manifest, current_sequence, &rows));
}

test "reject mixed prefill and decode samples" {
    var rows = sampleSet(.prefill);
    rows[2].phase = .decode;
    try testing.expectError(error.MixedPhase, validateSamples(&prefill_manifest, current_sequence, &rows));
}
