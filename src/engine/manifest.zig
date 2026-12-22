//! Offline G0 lock. A valid document can still describe a blocked installation.
//! File pins identify the required bytes; this does not authenticate local files.
const std = @import("std");

pub const max_bytes = 8 * 1024;

pub const Error = error{
    ManifestTooLarge,
    InvalidJson,
    DuplicateField,
    UnknownField,
    MissingField,
    UnsupportedSchema,
    UnsafeRuntime,
    InvalidSource,
    InvalidName,
    InvalidSize,
    InvalidHash,
    InvalidStatus,
};

pub const Blocker = enum {
    lfm3_tokenizer_support,
    lfm3_redistribution_review,
    llama_cpp_build_flags,
    linux_image,
    drivers,
    firmware,
};

const Blockers = std.enums.EnumSet(Blocker);

pub const Asset = struct {
    name: []const u8,
    size_bytes: u64,
    sha256: [32]u8,
};

pub const Pair = struct {
    backbone: Asset,
    mmproj: Asset,
};

/// Contains no references into the caller's JSON or the parser's scratch space.
pub const Report = struct {
    blockers: Blockers,
    q4_0: Pair,
    q8_0: Pair,
    base: struct {
        config: Asset,
        tokenizer_config: Asset,
        chat_template: Asset,
        processor_config: Asset,
        feature_extraction: Asset,
        tokenizer: Asset,
    },

    pub fn allRequiredPinned(self: *const Report) bool {
        return self.blockers.count() == 0;
    }
};

// The default JSON decoder also accepts numeric strings, integral floats and
// arrays of bytes for strings. Require the original token types instead.
const UInt = struct {
    value: u64,

    pub fn jsonParse(_: std.mem.Allocator, source: *std.json.Scanner, _: std.json.ParseOptions) !UInt {
        const token = try source.next();
        if (token != .number) return error.UnexpectedToken;
        return .{ .value = try std.fmt.parseInt(u64, token.number, 10) };
    }
};

const Text = struct {
    value: []const u8,

    pub fn jsonParse(allocator: std.mem.Allocator, source: *std.json.Scanner, options: std.json.ParseOptions) !Text {
        const limit = options.max_value_len.?;
        const value: []const u8 = switch (try source.nextAllocMax(allocator, .alloc_if_needed, limit)) {
            inline .string, .allocated_string => |text| text,
            else => return error.UnexpectedToken,
        };
        // Borrowed strings bypass nextAllocMax's allocation limit.
        if (value.len > limit) return error.ValueTooLong;
        return .{ .value = value };
    }

    fn is(self: Text, expected: []const u8) bool {
        return std.mem.eql(u8, self.value, expected);
    }

    fn require(self: Text, expected: []const u8) Error!void {
        if (!self.is(expected)) return error.InvalidStatus;
    }

    fn pending(self: Text, expected: []const u8, blockers: *Blockers, blocker: Blocker) Error!void {
        // Only a reviewed pin in the engine can retire a blocker, never a
        // status change in an untrusted document.
        if (!self.is(expected)) return error.InvalidStatus;
        blockers.insert(blocker);
    }
};

const FileEntry = struct {
    name: Text,
    size_bytes: UInt,
    sha256: Text,

    fn pin(self: FileEntry, comptime name: []const u8, comptime size: u64, comptime hex: *const [64]u8) Error!Asset {
        if (!self.name.is(name)) return error.InvalidName;
        if (self.size_bytes.value != size) return error.InvalidSize;
        if (!self.sha256.is(hex)) return error.InvalidHash;
        const digest = comptime blk: {
            var bytes: [32]u8 = undefined;
            _ = std.fmt.hexToBytes(&bytes, hex) catch @compileError("invalid G0 SHA-256 pin");
            break :blk bytes;
        };
        return .{ .name = name, .size_bytes = size, .sha256 = digest };
    }
};

const PairEntry = struct { backbone: FileEntry, mmproj: FileEntry };

// Fixed object shapes bound nesting and cardinality. No defaults: every field
// must be supplied, including negative runtime permissions and blocked inputs.
const Document = struct {
    schema_version: UInt,
    status: Text,
    runtime: struct {
        engine: Text,
        zig_version: Text,
        provisioning: Text,
        downloader: bool,
        immutable_model_store: bool,
        gguf_mmap: Text,
        c_inference_runtime: bool,
        onnx_runtime: bool,
        tflite_runtime: bool,
    },
    lfm3_omni: struct {
        family: Text,
        license: Text,
        redistribution_review: Text,
        gguf: struct {
            source_url: Text,
            revision: Text,
            q4_0: PairEntry,
            q8_0: PairEntry,
        },
        base: struct {
            source_url: Text,
            revision: Text,
            config: FileEntry,
            tokenizer_config: FileEntry,
            chat_template: FileEntry,
            processor_config: FileEntry,
            feature_extraction: FileEntry,
            tokenizer: FileEntry,
        },
    },
    llama_cpp: struct {
        role: Text,
        source_url: Text,
        version: Text,
        revision: Text,
        build_flags: Text,
    },
    zztok: struct {
        source_url: Text,
        revision: Text,
        license: Text,
        lfm3_tokenizer_support: Text,
    },
    wake_word: struct { status: Text, reason: Text },
    silero_vad: struct {
        family: Text,
        source_url: Text,
        repository_license: Text,
        status: Text,
        reason: Text,
    },
    platform: struct { linux_image: Text, drivers: Text, firmware: Text },

    fn checkSources(self: *const Document) Error!void {
        const model = &self.lfm3_omni;
        if (!model.family.is("LFM3-Omni-2B") or !model.license.is("LFM Open License v1.0") or
            !model.gguf.source_url.is("https://huggingface.co/LiquidAI/LFM3-Omni-2B-GGUF") or
            !model.gguf.revision.is("d508b88f08a5b4286f2d2805a6a8d69a0ff44c72") or
            !model.base.source_url.is("https://huggingface.co/LiquidAI/LFM3-Omni-2B") or
            !model.base.revision.is("481be81f08f3a8f6bec402b3f413a8f07fa9f660") or
            !self.llama_cpp.role.is("offline-reference-only") or
            !self.llama_cpp.source_url.is("https://github.com/ggml-org/llama.cpp") or
            !self.llama_cpp.version.is("v0.8.0") or
            !self.llama_cpp.revision.is("8642541b255bfb5dc39cd351a178be09013a55d6") or
            !self.zztok.source_url.is("https://github.com/mfuntowicz/zztok") or
            !self.zztok.revision.is("df6e55008d4ca884879000f22ab406d0ef80c022788f50e40bfa6543502a1e50") or
            !self.silero_vad.family.is("Silero VAD") or
            !self.silero_vad.source_url.is("https://github.com/snakers4/silero-vad") or
            !self.silero_vad.repository_license.is("MIT")) return error.InvalidSource;
    }

    fn requiredBlockers(self: *const Document) Error!Blockers {
        var blockers: Blockers = .empty;
        // Activation is deliberately late: G4W wake word and G4V Silero VAD
        // do not gate G0-G4 or the push-to-talk feasibility work.
        try self.wake_word.status.require("deferred-to-g4w");
        try self.silero_vad.status.require("deferred-to-g4v");
        try self.wake_word.reason.require("Deferred to late G4W; candidate hey_jarvis_v0.1.onnx from openWakeWord v0.5.1; phrase, negative corpus and CC BY-NC-SA weights need owner review.");
        try self.silero_vad.reason.require("Deferred to late G4V; pin official Silero VAD version/weights, offline conversion and reference vectors before activation.");
        // zztok is authored and owned by the project owner; its license is
        // accepted by the owner and is not a G0 blocker.
        try self.zztok.license.require("author-owned");
        try self.zztok.lfm3_tokenizer_support.pending("pending", &blockers, .lfm3_tokenizer_support);
        try self.lfm3_omni.redistribution_review.pending("pending", &blockers, .lfm3_redistribution_review);
        try self.llama_cpp.build_flags.pending("pending", &blockers, .llama_cpp_build_flags);
        try self.platform.linux_image.pending("pending", &blockers, .linux_image);
        try self.platform.drivers.pending("pending", &blockers, .drivers);
        try self.platform.firmware.pending("pending", &blockers, .firmware);
        return blockers;
    }
};

/// Check against the independently reviewed source, role, size and digest for
/// every input. An attacker cannot replace both a file and its manifest pin.
pub fn validate(input: []const u8) Error!Report {
    if (input.len > max_bytes) return error.ManifestTooLarge;
    var scratch: [max_bytes]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&scratch);
    const doc = std.json.parseFromSliceLeaky(Document, fixed.allocator(), input, .{
        .duplicate_field_behavior = .@"error",
        .ignore_unknown_fields = false,
        .max_value_len = 256,
    }) catch |err| switch (err) {
        error.DuplicateField => return error.DuplicateField,
        error.UnknownField => return error.UnknownField,
        error.MissingField => return error.MissingField,
        error.ValueTooLong, error.OutOfMemory => return error.ManifestTooLarge,
        else => return error.InvalidJson,
    };
    if (doc.schema_version.value != 1) return error.UnsupportedSchema;
    const runtime = &doc.runtime;
    if (!runtime.engine.is("voiced-unified-zig") or !runtime.zig_version.is("0.17.1") or
        !runtime.provisioning.is("out-of-band") or runtime.downloader or !runtime.immutable_model_store or
        !runtime.gguf_mmap.is("read-only-private") or runtime.c_inference_runtime or
        runtime.onnx_runtime or runtime.tflite_runtime) return error.UnsafeRuntime;
    try doc.checkSources();

    const gguf = &doc.lfm3_omni.gguf;
    const base = &doc.lfm3_omni.base;
    const report: Report = .{
        .blockers = try doc.requiredBlockers(),
        .q4_0 = .{
            .backbone = try gguf.q4_0.backbone.pin("LFM3-Omni-2B-Q4_0.gguf", 1_049_617_920, "6d2273a383b92dd7c5db0eb4c8dfeae13e805b485a6621c4b391ae179c2b5f28"),
            .mmproj = try gguf.q4_0.mmproj.pin("mmproj-LFM3-Omni-2B-Q4_0.gguf", 270_576_544, "c7341273f1757b33ccd9e6f8b17007eb81307d26c90d8c36c22efb45fd3d82eb"),
        },
        .q8_0 = .{
            .backbone = try gguf.q8_0.backbone.pin("LFM3-Omni-2B-Q8_0.gguf", 1_846_240_768, "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4"),
            .mmproj = try gguf.q8_0.mmproj.pin("mmproj-LFM3-Omni-2B-Q8_0.gguf", 506_842_528, "8a25f9d1931244429de404fccacfb7fb933970a36aa5688d2f5069f29c6b27b1"),
        },
        .base = .{
            .config = try base.config.pin("config.json", 5912, "17e3792551ef56b37e85bbd1e6e968f70dc5b4b14c96f1339d0be85e0ba46875"),
            .tokenizer_config = try base.tokenizer_config.pin("tokenizer_config.json", 674, "ee4860abad5b84284f816d2812fc23a7477ce827ed6b4708af9a02c68ed00c7c"),
            .chat_template = try base.chat_template.pin("chat_template.jinja", 13_847, "9afb22cfc3d1ea4335003a51a53e84b8d5e39694b7f10327e80357ba936ce643"),
            .processor_config = try base.processor_config.pin("processor_config.json", 2374, "dd756829f85a10d343c4488c7d3479d3dc782e6f35721b7dae2fb588f781fc4a"),
            .feature_extraction = try base.feature_extraction.pin("feature_extraction_lfm3_omni.py", 8935, "bafd4bcf85d17c0bbf5cf213633935a6b03c731e55a348e70b0ecaf5a876ef5e"),
            .tokenizer = try base.tokenizer.pin("tokenizer.json", 17_908_634, "41927bd314d17d7d7fadb44e10cd0919f7b71528d7741596d8cbd15c6945ec44"),
        },
    };
    if (!doc.status.is(if (report.allRequiredPinned()) "all-required-pinned" else "blocked")) return error.InvalidStatus;
    return report;
}

fn fixture() ![]u8 {
    // Prefer the checkout containing the cached test executable. For an
    // external cache, also search from the invocation directory.
    const io = std.testing.io;
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try std.process.executableDirPath(io, &buf);
    const exe_dir = try std.Io.Dir.openDirAbsolute(io, buf[0..len], .{});
    defer exe_dir.close(io);

    const path = "config/ai/g0-manifest.json";
    const candidates = [_][]const u8{
        path,
        "../" ++ path,
        "../../" ++ path,
        "../../../" ++ path,
        "../../../../" ++ path,
        "../../../../../" ++ path,
    };
    for ([_]std.Io.Dir{ exe_dir, .cwd() }) |dir| {
        for (candidates) |candidate| {
            return dir.readFileAlloc(io, candidate, std.testing.allocator, .limited(max_bytes)) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
        }
    }
    return error.FixtureNotFound;
}

fn expectChange(input: []const u8, before: []const u8, after: []const u8, expected: Error) !void {
    const changed = try std.mem.replaceOwned(u8, std.testing.allocator, input, before, after);
    defer std.testing.allocator.free(changed);
    try std.testing.expectError(expected, validate(changed));
}

test "G0 manifest supplies matched GGUF pairs and exact base model pins" {
    const input = try fixture();
    defer std.testing.allocator.free(input);
    const report = try validate(input);
    try std.testing.expectEqualStrings("LFM3-Omni-2B-Q4_0.gguf", report.q4_0.backbone.name);
    try std.testing.expectEqualStrings("mmproj-LFM3-Omni-2B-Q8_0.gguf", report.q8_0.mmproj.name);
    try std.testing.expectEqual(2_353_083_296, report.q8_0.backbone.size_bytes + report.q8_0.mmproj.size_bytes);
    try std.testing.expectEqualStrings("41927bd314d17d7d7fadb44e10cd0919f7b71528d7741596d8cbd15c6945ec44", &std.fmt.bytesToHex(report.base.tokenizer.sha256, .lower));
}

test "G0 manifest defers activation and retains unresolved tokenizer and platform inputs" {
    const input = try fixture();
    defer std.testing.allocator.free(input);
    const report = try validate(input);
    try std.testing.expect(!report.allRequiredPinned());
    try std.testing.expectEqual(@as(usize, 6), report.blockers.count());
    try std.testing.expect(report.blockers.contains(.lfm3_tokenizer_support));
    try expectChange(input, "deferred-to-g4w", "pinned", error.InvalidStatus);
    try expectChange(input, "deferred-to-g4v", "pinned", error.InvalidStatus);
    try expectChange(input, "author-owned", "not-yet-selected", error.InvalidStatus);
    try expectChange(input, "blocked", "all-required-pinned", error.InvalidStatus);
}

test "G0 manifest rejects substitutions even with well-formed hashes and sizes" {
    const input = try fixture();
    defer std.testing.allocator.free(input);
    try expectChange(input, "6d2273a3", "6d2273a4", error.InvalidHash);
    try expectChange(input, "9afb22cf", "not-hex", error.InvalidHash);
    try expectChange(input, "506842528", "506842529", error.InvalidSize);
    try expectChange(input, "17908634", "0", error.InvalidSize);
    try expectChange(input, "mmproj-LFM3-Omni-2B-Q4_0.gguf", "mmproj-LFM3-Omni-2B-Q8_0.gguf", error.InvalidName);
    try expectChange(input, "481be81f", "481be81e", error.InvalidSource);
    try expectChange(input, "df6e5500", "df6e5501", error.InvalidSource);
}

test "G0 manifest rejects unknown, duplicate, missing, mistyped and oversized input" {
    const input = try fixture();
    defer std.testing.allocator.free(input);
    try expectChange(input, "\"schema_version\": 1", "\"schema_version\": 2", error.UnsupportedSchema);
    try expectChange(input, "\"schema_version\": 1", "\"schema_version\": 1, \"extra\": true", error.UnknownField);
    try expectChange(input, "\"size_bytes\": 5912", "\"size_bytes\": 5912, \"\\u0073ize_bytes\": 5912", error.DuplicateField);
    try expectChange(input, "\"name\": \"chat_template.jinja\",", "", error.MissingField);
    try expectChange(input, "1049617920", "\"1049617920\"", error.InvalidJson);
    try expectChange(input, "1049617920", "1049617920.0", error.InvalidJson);
    try expectChange(input, "1049617920", "18446744073709551616", error.InvalidJson);
    try expectChange(input, "\"v0.8.0\"", "[118,48,46,56,46,48]", error.InvalidJson);
    try std.testing.expectError(error.InvalidJson, validate(input[0 .. input.len / 2]));
    const oversized: [max_bytes + 1]u8 = @splat(' ');
    try std.testing.expectError(error.ManifestTooLarge, validate(&oversized));
}

test "G0 manifest cannot weaken offline native runtime constraints" {
    const input = try fixture();
    defer std.testing.allocator.free(input);
    try expectChange(input, "\"downloader\": false", "\"downloader\": true", error.UnsafeRuntime);
    try expectChange(input, "read-only-private", "read-write-shared", error.UnsafeRuntime);
    try expectChange(input, "\"onnx_runtime\": false", "\"onnx_runtime\": true", error.UnsafeRuntime);
}
