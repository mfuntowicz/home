//! CPU stage benchmark: --warmup 1 --iterations 3 --threads 4.
//! --hexagon runs GGUF projections and attention on the cDSP; --hexagon-int8
//! opts into W8A8 text prefill. Weights are packed on load unless supplied. Set
//! DSP_LIBRARY_PATH to the trusted directory containing libhome_omni_skel.so.
//! --gpu requires hardware Vulkan; --gpu-software permits a CPU ICD for
//! validation. No benchmark silently falls back on accelerator failure.
//! Set HOME_LFM3_BACKBONE, HOME_LFM3_MMPROJ and/or HOME_LFM3_TOKENIZER
//! to local model files. Unset paths skip only the dependent stages.
//! Use --json for a single record consumable by tools/ai/bench_compare.py.
//! --prefill-lengths N,... runs only independent text prompts through logits.
//! --profile-out PATH records the last timed long text prefill.
const std = @import("std");
const engine = @import("engine");
const omni = @import("omni");
const vulkan = engine.vulkan;
const tokenizer = engine.tokenizer;
const text = engine.lfm3_text;
const mel = engine.mel;
const audio = engine.lfm3_audio;
const depth = engine.lfm3_depth;
const codec = engine.liquid_codec;
const graph = engine.lfm3_omni_config.graph;
const allocator = std.heap.smp_allocator;
const HexagonMode = enum {
    none,
    fp16,
    int8,

    fn name(self: HexagonMode) []const u8 {
        return switch (self) {
            .none => "cpu",
            .fp16 => "cpu+hexagon-int4-fp16",
            .int8 => "cpu+hexagon-int4-w8a8-fp16",
        };
    }
};
const DeviceTimes = engine.kernels.hexagon.DeviceTimes;
const max_prefill_lengths = 64;

// Pinned no-BOS tokenizer fixture. The backbone can run without a tokenizer.
const prompt = "Éteins la lumière de la cuisine.";
const prompt_ids = [_]u32{ 5148, 91636, 443, 46924, 324, 443, 26883, 22 };
const base_tokens = [_]u32{124894} ++ prompt_ids;
const max_decode_tokens = text.max_seq - base_tokens.len;
const long_decode_stage = "lfm3_text_decode_after_prefill";
const frames = mel.frameCount(mel.sample_rate_hz) catch unreachable;
const frame = .{ 0, 2015, 99, 1, 47, 1500, 81, 3, 2, 101, 982, 800 };

// Fixed audio prompt spans for prefillAudio: the pinned BOS/vision_start
// prefix and vision_end/pinned prompt suffix around real projected rows.
const audio_prefix = [_]u32{ 124894, 125009 };
const audio_suffix = [_]u32{ 125010, 5148, 91636, 443, 46924, 324, 443, 26883, 22 };

pub fn main(init: std.process.Init) u8 {
    var bench: Bench = .{ .io = init.io };
    bench.run(init) catch |err| {
        std.debug.print("ERROR {s} ({s})\n", .{ bench.current, @errorName(err) });
        return 1;
    };
    return 0;
}

const ModelStage = enum { tokenizer, lfm3_text, lfm3_audio, lfm3_depth, liquid_codec };
const ModelInfo = struct { load_ns: u64, dtype: ?[]const u8 };
const HexagonStats = struct { prepare_ns: u64, projections: usize, attentions: usize, wait_mode: []const u8 };

// Paired prefill/decode samples share a loop, not an attribution window.
const Work = struct {
    commands: usize = 0,
    int8_commands: usize = 0,
    device: DeviceTimes = .{},
};
const Timer = struct {
    start: std.Io.Timestamp,
    cpu_start: ?std.Io.Timestamp,
    work: Work,
};
const Sample = struct {
    ns: u64,
    hexagon: HexagonMode,
    device: ?DeviceTimes = null,
    cpu_ns: ?u64 = null,

    fn lessThan(_: void, a: Sample, b: Sample) bool {
        return a.ns < b.ns;
    }
};

fn midpoint(a: u64, b: u64) u64 {
    return @min(a, b) + (@max(a, b) - @min(a, b)) / 2;
}

// Keep device times paired with the wall-clock observation(s) that select
// the median. An independent median of each device counter can mix runs.
fn selectedDeviceTimes(lo: Sample, hi: Sample) ?DeviceTimes {
    var times = lo.device orelse return null;
    inline for (@typeInfo(DeviceTimes).@"struct".field_names) |key| {
        @field(times, key) = midpoint(@field(times, key), @field(hi.device.?, key));
    }
    return times;
}

fn writeFields(json: *std.json.Stringify, fields: anytype) !void {
    inline for (@typeInfo(@TypeOf(fields)).@"struct".field_names) |key| {
        try json.objectField(key);
        try json.write(@field(fields, key));
    }
}

const Bench = struct {
    io: std.Io,
    pool: engine.threadpool.Pool = undefined,
    exec: engine.kernels.Execution = .{},
    warmup: usize = 1,
    iterations: usize = 3,
    threads: usize = 4,
    decode_tokens: usize = 32,
    long_prefill: usize = 32,
    long_decode: usize = 0,
    prefill_lengths: [max_prefill_lengths]usize = undefined,
    prefill_count: usize = 0,
    profile_out: ?[]const u8 = null,
    hexagon: HexagonMode = .none,
    hexagon_sleep: bool = false,
    measured_hexagon: bool = false,
    resident: ?omni.Models = null,
    long_prefill_top_token: ?u32 = null,
    audio_seconds: [7]u8 = @splat(0),
    audio_count: usize = 0,
    times: []Sample = undefined,
    current: []const u8 = "options",
    current_buffer: [64]u8 = undefined,
    measured: usize = 0,
    skipped: usize = 0,
    json: ?*std.json.Stringify = null,
    models: struct {
        tokenizer: ?ModelInfo = null,
        lfm3_text: ?ModelInfo = null,
        lfm3_audio: ?ModelInfo = null,
        lfm3_depth: ?ModelInfo = null,
        liquid_codec: ?ModelInfo = null,
    } = .{},

    fn run(self: *Bench, init: std.process.Init) !void {
        var args = try init.minimal.args.iterateAllocator(allocator);
        defer args.deinit();
        _ = args.next();
        var placement: engine.threadpool.Pool.Placement = .highest_capacity;
        var gpu = false;
        var gpu_config: vulkan.Config = .{};
        var gpu_options = false;
        var matmul = false;
        var shapes = false;
        var text_options = false;
        // All fields are fixed benchmark metadata, never file paths or prompts.
        // Keep the entire object private until all measurements succeed.
        // Heap allocation keeps --shapes plus seven audio durations well below
        // the writer limit; the buffer lives until stdout consumes it.
        const buffer = try allocator.alloc(u8, 256 * 1024);
        defer allocator.free(buffer);
        var out = std.Io.Writer.fixed(buffer);
        var json: std.json.Stringify = .{ .writer = &out, .options = .{ .emit_null_optional_fields = false } };
        var help = false;
        while (args.next()) |arg| {
            if (std.mem.eql(u8, arg, "--help")) {
                help = true;
                continue;
            }
            if (std.mem.eql(u8, arg, "--json")) {
                self.json = &json;
                continue;
            }
            if (std.mem.eql(u8, arg, "--profile-out")) {
                const path = args.next() orelse return error.MissingValue;
                if (path.len == 0 or std.mem.startsWith(u8, path, "--")) return error.MissingValue;
                self.profile_out = path;
                continue;
            }
            if (std.mem.eql(u8, arg, "--no-placement")) {
                placement = .default;
                continue;
            }
            const int8_prefill = std.mem.eql(u8, arg, "--hexagon-int8");
            if (int8_prefill or std.mem.eql(u8, arg, "--hexagon")) {
                if (self.hexagon != .none) return error.ConflictingAccelerators;
                self.hexagon = if (int8_prefill) .int8 else .fp16;
                continue;
            }
            if (std.mem.eql(u8, arg, "--hexagon-sleep")) {
                if (self.hexagon_sleep) return error.DuplicateHexagonSleep;
                self.hexagon_sleep = true;
                continue;
            }
            if (std.mem.eql(u8, arg, "--gpu") or std.mem.eql(u8, arg, "--gpu-software")) {
                gpu = true;
                if (std.mem.eql(u8, arg, "--gpu-software")) gpu_config.allow_software = true;
                continue;
            }
            if (std.mem.eql(u8, arg, "--gpu-cache-mb")) {
                const value = args.next() orelse return error.MissingValue;
                const mb = std.fmt.parseInt(usize, value, 10) catch return error.InvalidGpuCacheMB;
                if (mb == 0 or mb > vulkan.max_cache_bytes >> 20) return error.InvalidGpuCacheMB;
                gpu_config.cache_bytes = mb << 20;
                gpu_options = true;
                continue;
            }
            if (std.mem.eql(u8, arg, "--gpu-timeout-ms")) {
                const value = args.next() orelse return error.MissingValue;
                const ms = std.fmt.parseInt(u32, value, 10) catch return error.InvalidGpuTimeout;
                if (ms == 0 or ms > 120_000) return error.InvalidGpuTimeout;
                gpu_config.timeout_ms = ms;
                gpu_options = true;
                continue;
            }
            if (std.mem.eql(u8, arg, "--matmul")) {
                matmul = true;
                continue;
            }
            if (std.mem.eql(u8, arg, "--shapes")) {
                shapes = true;
                continue;
            }
            if (std.mem.eql(u8, arg, "--prefill-lengths")) {
                if (self.prefill_count != 0) return error.InvalidPrefillLengths;
                const value = args.next() orelse return error.MissingValue;
                var parts = std.mem.splitScalar(u8, value, ',');
                while (parts.next()) |part| {
                    if (part.len == 0 or self.prefill_count == self.prefill_lengths.len) return error.InvalidPrefillLengths;
                    for (part) |c| if (!std.ascii.isDigit(c)) return error.InvalidPrefillLengths;
                    const n = std.fmt.parseInt(usize, part, 10) catch return error.InvalidPrefillLengths;
                    if (n == 0 or n > text.max_seq) return error.InvalidPrefillLengths;
                    if (std.mem.findScalar(usize, self.prefill_lengths[0..self.prefill_count], n) != null) return error.InvalidPrefillLengths;
                    self.prefill_lengths[self.prefill_count] = n;
                    self.prefill_count += 1;
                }
                continue;
            }
            if (std.mem.eql(u8, arg, "--audio-seconds-list")) {
                const value = args.next() orelse return error.MissingValue;
                if (value.len == 0) return error.InvalidAudioSecondsList;
                var parts = std.mem.splitScalar(u8, value, ',');
                while (parts.next()) |part| {
                    if (part.len == 0) return error.InvalidAudioSecondsList;
                    const seconds = std.fmt.parseInt(u8, part, 10) catch return error.InvalidAudioSecondsList;
                    if (seconds < 1 or seconds > 7) return error.InvalidAudioSecondsList;
                    if (self.audio_count == self.audio_seconds.len) return error.InvalidAudioSecondsList;
                    for (self.audio_seconds[0..self.audio_count]) |seen| {
                        if (seen == seconds) return error.InvalidAudioSecondsList;
                    }
                    self.audio_seconds[self.audio_count] = seconds;
                    self.audio_count += 1;
                }
                continue;
            }
            const option = if (std.mem.eql(u8, arg, "--warmup"))
                &self.warmup
            else if (std.mem.eql(u8, arg, "--iterations"))
                &self.iterations
            else if (std.mem.eql(u8, arg, "--threads"))
                &self.threads
            else blk: {
                text_options = true;
                if (std.mem.eql(u8, arg, "--decode-tokens")) break :blk &self.decode_tokens;
                if (std.mem.eql(u8, arg, "--long-prefill")) break :blk &self.long_prefill;
                if (std.mem.eql(u8, arg, "--long-decode")) break :blk &self.long_decode;
                return error.UnknownOption;
            };
            const value = args.next() orelse return error.MissingValue;
            option.* = try std.fmt.parseInt(u16, value, 10);
        }
        const use_hexagon = self.hexagon != .none;
        if (self.hexagon_sleep and !use_hexagon) return error.HexagonSleepRequiresHexagon;
        if (gpu and use_hexagon) return error.ConflictingAccelerators;
        if (help) {
            const usage = std.fmt.comptimePrint(
                \\Options: --warmup N (1) --iterations N (3) --threads N (4) --no-placement --json
                \\         --hexagon (CPU+Hexagon INT4/FP16; requires HOME_LFM3_BACKBONE or HOME_LFM3_MMPROJ)
                \\         --hexagon-int8 (W8A8 text prefill panels; requires HOME_LFM3_BACKBONE and 8 MiB VTCM)
                \\           choose one Hexagon mode; incompatible with GPU options
                \\           optional prepacks: HOME_LFM3_BACKBONE_HMX HOME_LFM3_MMPROJ_HMX
                \\           set DSP_LIBRARY_PATH for libhome_omni_skel.so
                \\           synthetic products remain on CPU in either Hexagon mode
                \\         --hexagon-sleep (force ordinary timer sleeps instead of io_uring
                \\           timed waits; requires either Hexagon mode)
                \\         --gpu [--gpu-cache-mb N] [--gpu-timeout-ms N] (Vulkan hardware only)
                \\         --gpu-software permits a software ICD when no GPU is visible
                \\         --matmul adds Q8_0, Q4_0, Q6_K and F32 256x2048x8 products
                \\         --shapes adds Q8_0/Q4_0 projections at 2048x2048, 7680x2048 and 2048x7680
                \\           matmul n=1,8,16; native CPU Batch n=9,16 plus 2048x2048x1
                \\         --prefill-lengths N1,N2,.. (1..{d} unique lengths, each 1..{d})
                \\           only independent text prefills through final logits; requires HOME_LFM3_BACKBONE
                \\           CPU or either Hexagon mode; no GPU, synthetic, audio, decode or --long-prefill options
                \\           floor = minimum tokens_per_s across lengths, from each wall-time median
                \\           --profile-out captures the last timed sample of the last length
                \\         --decode-tokens N (32, 1..{d}) after 9 tokens: lfm3_text_decode_loop (fixed IDs)
                \\           and lfm3_text_decode_loop_greedy (finite check and argmax)
                \\         --long-prefill P (32, 1..{d}) tokens for lfm3_text_prefill_long
                \\         --profile-out PATH writes the last timed long prefill to separate JSON
                \\           (requires HOME_LFM3_BACKBONE)
                \\         --long-decode N (0, 0..{d}, P + N <= {d}) adds lfm3_text_decode_after_prefill
                \\           (fixed IDs after P tokens; prefill excluded from timing)
                \\         --audio-seconds-list D1,D2,.. (optional, each 1..7; default none) adds
                \\           mel_<D>s, lfm3_audio_<D>s, lfm3_text_prefill_audio_<D>s (text model
                \\           over cached audio rows), and lfm3_speech_output_<D>s (nominal seconds,
                \\           rounded up to complete 80 ms codec frames; exact samples in metrics)
                \\Optional files: HOME_LFM3_BACKBONE HOME_LFM3_MMPROJ HOME_LFM3_TOKENIZER
            , .{ max_prefill_lengths, text.max_seq, max_decode_tokens, text.max_seq, max_decode_tokens, text.max_seq });
            if (self.json == null) return self.line("{s}", .{usage});
            try json.write(.{ .schema_version = 1, .help = usage });
            try out.writeByte('\n');
            return std.Io.File.stdout().writeStreamingAll(self.io, out.buffered());
        }
        if (self.iterations == 0) return error.InvalidIterations;
        const prefill_only = self.prefill_count != 0;
        if (prefill_only and (gpu or gpu_options or matmul or shapes or self.audio_count != 0 or text_options))
            return error.ConflictingPrefillOptions;
        if (self.decode_tokens == 0 or self.decode_tokens > max_decode_tokens) return error.InvalidDecodeTokens;
        if (self.long_prefill == 0 or self.long_prefill > text.max_seq) return error.InvalidLongPrefill;
        if (self.long_decode > max_decode_tokens or self.long_decode > text.max_seq - self.long_prefill) return error.InvalidLongDecode;
        if (gpu_options and !gpu) return error.GpuOptionRequiresGpu;
        const backbone = try modelAsset(init, "HOME_LFM3_BACKBONE", use_hexagon);
        if (prefill_only and backbone == null) {
            self.current = "--prefill-lengths requires HOME_LFM3_BACKBONE";
            return error.PrefillRequiresBackbone;
        }
        if (self.hexagon == .int8 and backbone == null) {
            self.current = "--hexagon-int8 requires HOME_LFM3_BACKBONE";
            return error.PrefillRequiresBackbone;
        }
        const mmproj = if (prefill_only) null else try modelAsset(init, "HOME_LFM3_MMPROJ", use_hexagon);
        if (use_hexagon and backbone == null and mmproj == null) {
            self.current = "--hexagon requires HOME_LFM3_BACKBONE or HOME_LFM3_MMPROJ";
            return error.HexagonRequiresModel;
        }
        var profiler: engine.kernels.profile.Profiler = .{ .allocator = allocator, .io = self.io };
        if (self.profile_out != null) {
            if (backbone == null) return error.ProfileRequiresBackbone;
            self.exec.profile = &profiler;
        }
        defer if (self.profile_out != null) {
            self.exec.profile = null;
            profiler.deinit();
        };
        try self.pool.initConfig(self.io, .{ .threads = self.threads, .placement = placement });
        defer self.pool.deinit();
        self.exec.pool = &self.pool;
        if (backbone != null or mmproj != null) {
            self.current = if (use_hexagon) "Hexagon load and prepare models" else "load models";
            self.resident = try omni.Models.init(allocator, self.io, .{
                .placement = if (use_hexagon) .hexagon else .cpu,
                .int8_prefill = self.hexagon == .int8,
                .hexagon_sleep = self.hexagon_sleep,
                .backbone = backbone,
                .mmproj = mmproj,
            });
        }
        errdefer if (self.resident) |*models| models.deinit() catch {};
        var gpu_backend: vulkan.Backend = .{};
        if (gpu) {
            self.current = "Vulkan open (check libvulkan.so.1, ICD and render permissions)";
            gpu_backend = try vulkan.Backend.open(gpu_config);
            self.exec.gpu_backend = &gpu_backend;
        }
        errdefer if (self.exec.gpu_backend) |vk| vk.close() catch {};
        const gpu_caps = gpu_backend.capabilities();
        const backend_name: []const u8 = if (gpu_caps) |info|
            (if (info.software) "cpu+vulkan-software" else "cpu+vulkan")
        else
            self.hexagon.name();
        self.current = "benchmark setup";
        self.times = try allocator.alloc(Sample, self.warmup + self.iterations);
        defer allocator.free(self.times);
        if (self.json != null) {
            try json.beginObject();
            try writeFields(&json, .{
                .schema_version = 1,
                .engine = "native",
                .backend = backend_name,
                .threads = self.threads,
                .placement_requested = placement,
                .placement_applied = if (self.pool.placementApplied()) "highest_capacity" else "default",
                .warmup = self.warmup,
                .iterations = self.iterations,
            });
            if (gpu_caps) |capabilities| try writeFields(&json, .{
                .gpu = .{ .config = gpu_config, .capabilities = capabilities },
            });
            try json.objectField("stages");
            try json.beginArray();
        } else {
            try self.line("LFM3-Omni {s}={s} threads={d} warmup={d} iterations={d} placement={s}", .{
                if (use_hexagon) "requested_backend" else "backend",                                                            backend_name, self.threads, self.warmup, self.iterations,
                if (self.pool.placementApplied()) "highest_capacity" else if (placement == .default) "default" else "fallback",
            });
            if (gpu_caps) |info| try self.line("vulkan_device={s} software={} vendor={x} device={x} api={x} driver={x} queue={d} cache_bytes={d} timeout_ms={d}", .{
                info.device_name, info.software, info.vendor_id, info.device_id, info.api_version, info.driver_version, info.queue_family, gpu_config.cache_bytes, gpu_config.timeout_ms,
            });
        }

        if (self.resident) |*models| {
            const loads = models.load_ns;
            if (models.text) |*model| try self.recordLoad(.lfm3_text, loads.text, @tagName(model.layers[0].up.dtype));
            if (models.audio) |*model| try self.recordLoad(.lfm3_audio, loads.audio, @tagName(model.pre_encode.weight.dtype));
            if (models.depth) |*model| try self.recordLoad(.lfm3_depth, loads.depth, @tagName(model.out_embd.dtype));
            if (models.codec) |*model| try self.recordLoad(.liquid_codec, loads.codec, @tagName(model.input.weight.dtype));
        }
        const stats = if (prefill_only) blk: {
            try benchPrefillSweep(self);
            break :blk try self.closeModels();
        } else try self.benchSuite(init, backbone, mmproj, matmul, shapes);
        if (self.json != null) try json.endArray();
        if (self.exec.gpu_backend) |vk| {
            self.current = "gpu_close";
            try vk.close();
            self.exec.gpu_backend = null;
        }
        if (stats) |counts| {
            if (self.json != null) {
                try writeFields(&json, .{ .hexagon = counts });
            } else try self.line("hexagon_prepare_ns={d} hexagon_projections={d} hexagon_attentions={d}", .{
                counts.prepare_ns, counts.projections, counts.attentions,
            });
        }
        if (self.profile_out) |path| {
            self.current = "profile_out";
            try profiler.writeJson(path);
        }
        if (self.json != null) {
            self.current = "json";
            try writeFields(&json, .{
                .models = self.models,
                .long_prefill_top_token = self.long_prefill_top_token,
                .summary = .{ .measured = self.measured, .skipped = self.skipped, .statistic = "median" },
            });
            try json.endObject();
            try out.writeByte('\n');
            try std.Io.File.stdout().writeStreamingAll(self.io, out.buffered());
        } else try self.line("SUMMARY measured={d} skipped={d} statistic=median iterations={d}", .{ self.measured, self.skipped, self.iterations });
    }

    fn benchSuite(self: *Bench, init: std.process.Init, backbone: ?omni.Asset, mmproj: ?omni.Asset, matmul: bool, shapes: bool) !?HexagonStats {
        if (modelPath(init, "HOME_LFM3_TOKENIZER")) |path| {
            try benchTokenizer(self, path);
        } else try self.skip("HOME_LFM3_TOKENIZER", &.{"tokenizer"});

        if (backbone != null) {
            try self.finishWeights(benchText(self));
        } else {
            try self.skip("HOME_LFM3_BACKBONE", &.{
                "lfm3_text_prefill", "lfm3_text_decode", "lfm3_text_decode_loop", "lfm3_text_decode_loop_greedy", "lfm3_text_prefill_long",
            });
            if (self.long_decode != 0) try self.skipOne("HOME_LFM3_BACKBONE", long_decode_stage);
            for (self.audio_seconds[0..self.audio_count]) |d| {
                var stage_buffer: [48]u8 = undefined;
                const stage = try std.fmt.bufPrint(&stage_buffer, "lfm3_text_prefill_audio_{d}s", .{d});
                try self.skipOne("HOME_LFM3_BACKBONE", stage);
            }
        }

        const tables = mel.Tables.init();
        const pcm = try allocator.alloc(f32, mel.sample_rate_hz);
        defer allocator.free(pcm);
        const feature_values = try allocator.alloc(f32, frames * mel.mel_bins);
        defer allocator.free(feature_values);
        fillPcm(pcm);
        var features: mel.Features = undefined;
        for (self.times) |*ns| {
            const begin = self.start("mel");
            features = try mel.extract(&tables, .{}, pcm, feature_values);
            ns.* = try self.elapsed(begin);
            if (features.frames != frames) return error.UnexpectedFrameCount;
            try checkFinite(features.values);
        }
        try self.report("mel", self.times, null, .{ .samples = pcm.len, .frames = frames });
        for (self.audio_seconds[0..self.audio_count]) |d| {
            try benchMelDuration(self, &tables, d);
        }

        if (mmproj != null) {
            {
                var audio_outputs: [7]?[]f32 = @splat(null);
                defer {
                    for (audio_outputs) |output| {
                        if (output) |values| allocator.free(values);
                    }
                }
                try self.finishWeights(benchAudioSweep(self, &tables, features, backbone != null, &audio_outputs));
                if (backbone != null and self.audio_count != 0) {
                    try self.finishWeights(benchCombinedAudio(self, &audio_outputs));
                }
            }
            try self.finishWeights(benchDepth(self));
            try self.finishWeights(benchCodec(self));
            if (self.audio_count != 0) try self.finishWeights(benchSpeech(self));
        } else {
            try self.skip("HOME_LFM3_MMPROJ", &.{ "lfm3_audio", "lfm3_depth_pass", "lfm3_depth_feedback", "liquid_codec" });
            for (self.audio_seconds[0..self.audio_count]) |d| {
                var stage_buffer: [48]u8 = undefined;
                try self.skipOne("HOME_LFM3_MMPROJ", try std.fmt.bufPrint(&stage_buffer, "lfm3_audio_{d}s", .{d}));
                try self.skipOne("HOME_LFM3_MMPROJ", try std.fmt.bufPrint(&stage_buffer, "lfm3_speech_output_{d}s", .{d}));
                if (backbone != null) {
                    try self.skipOne("HOME_LFM3_MMPROJ", try std.fmt.bufPrint(&stage_buffer, "lfm3_text_prefill_audio_{d}s", .{d}));
                }
            }
        }
        // Release model memory before synthetic products, which use only
        // the base execution and never the resident model device.
        const stats = try self.closeModels();
        try benchProduct(self, .Q8_0, 1);
        try benchProduct(self, .Q4_0, 1);
        if (matmul) {
            inline for (.{ .Q8_0, .Q4_0, .Q6_K, .F32 }) |dtype| try benchProduct(self, dtype, 8);
        }
        if (shapes) try benchShapes(self);
        return stats;
    }

    fn line(self: *const Bench, comptime fmt: []const u8, args: anytype) !void {
        var buffer: [4096]u8 = undefined;
        const message = try std.fmt.bufPrint(&buffer, fmt ++ "\n", args);
        try std.Io.File.stdout().writeStreamingAll(self.io, message);
    }

    fn formatStage(self: *Bench, comptime fmt: []const u8, args: anytype) ![]const u8 {
        return try std.fmt.bufPrint(&self.current_buffer, fmt, args);
    }

    fn skipOne(self: *Bench, comptime key: []const u8, stage: []const u8) !void {
        if (self.json) |json| {
            try json.write(.{ .name = stage, .status = "skipped", .reason = key ++ " not set" });
        } else try self.line("SKIP {s} ({s} not set)", .{ stage, key });
        self.skipped += 1;
    }

    fn skip(self: *Bench, comptime key: []const u8, stages: []const []const u8) !void {
        for (stages) |stage| try self.skipOne(key, stage);
    }

    fn workCount(self: *const Bench) Work {
        if (self.resident) |*models| {
            if (models.device) |*device| return .{
                .commands = device.projections + device.attentions,
                .int8_commands = device.int8_commands,
                .device = device.deviceTimes(),
            };
        }
        return .{};
    }

    fn start(self: *Bench, stage: []const u8) Timer {
        self.current = stage;
        const work = self.workCount();
        // CPU clocks bracket the wall sample, never the setup or previous
        // prefill. Count all process threads, not just the submitting thread.
        const cpu = if (self.hexagon != .none) std.Io.Clock.cpu_process.now(self.io) else null;
        return .{ .start = std.Io.Clock.awake.now(self.io), .cpu_start = cpu, .work = work };
    }

    fn elapsed(self: *const Bench, begin: Timer) !Sample {
        const ns = begin.start.durationTo(std.Io.Clock.awake.now(self.io)).nanoseconds;
        const cpu_ns = if (begin.cpu_start) |cpu_start|
            std.math.cast(u64, cpu_start.durationTo(std.Io.Clock.cpu_process.now(self.io)).nanoseconds) orelse return error.InvalidClock
        else
            null;
        const work = self.workCount();
        var delta = work.device;
        if (work.commands != begin.work.commands) {
            inline for (@typeInfo(DeviceTimes).@"struct".field_names) |key| {
                @field(delta, key) = try std.math.sub(u64, @field(delta, key), @field(begin.work.device, key));
            }
        }
        return .{
            .ns = std.math.cast(u64, ns) orelse return error.InvalidClock,
            .device = if (work.commands != begin.work.commands) delta else null,
            .cpu_ns = if (work.commands != begin.work.commands) cpu_ns else null,
            .hexagon = if (work.int8_commands > begin.work.int8_commands)
                .int8
            else if (work.commands != begin.work.commands)
                .fp16
            else
                .none,
        };
    }

    fn closeModels(self: *Bench) !?HexagonStats {
        const models = if (self.resident) |*owner| owner else return null;
        defer self.resident = null;
        self.current = "close models";
        // Successful calls include warmup and untimed context preparation.
        const stats: ?HexagonStats = if (models.device) |*device| .{
            .prepare_ns = models.prepare_ns,
            .projections = device.projections,
            .attentions = device.attentions,
            .wait_mode = @tagName(device.transport.wait_mode),
        } else null;
        try models.deinit();
        if (self.hexagon != .none and !self.measured_hexagon) return error.NoHexagonWork;
        return stats;
    }

    fn recordLoad(self: *Bench, comptime stage: ModelStage, ns: u64, dtype: ?[]const u8) !void {
        const name = @tagName(stage);
        self.current = name;
        @field(self.models, name) = .{ .load_ns = ns, .dtype = dtype };
        if (self.json == null) try self.line("load={s} ns={d}", .{ name, ns });
    }

    // Keep Vulkan cache boundaries identical for model and synthetic stages.
    // Preserve the measurement error if it also disabled the backend.
    fn finishWeights(self: *Bench, result: anytype) !void {
        const gpu_cleared = if (self.exec.gpu_backend) |vk| vk.clearWeights() else {};
        try result;
        gpu_cleared catch |err| {
            self.current = "gpu_clear_weights";
            return err;
        };
    }

    fn report(self: *Bench, name: []const u8, times: []Sample, comptime model: ?ModelStage, metrics: anytype) !void {
        const samples = times[self.warmup..];
        std.mem.sort(Sample, samples, {}, Sample.lessThan);
        const lo = samples[(samples.len - 1) / 2];
        const hi = samples[samples.len / 2];
        const median = lo.ns + (hi.ns - lo.ns) / 2;
        if (median == 0) return error.InsufficientClockResolution;
        const rss = rssBytes(self.io);
        const stage_backend: ?[]const u8 = if (self.hexagon != .none) blk: {
            const mode = samples[0].hexagon;
            for (samples[1..]) |sample| {
                if (sample.hexagon != mode) return error.InconsistentBackend;
            }
            if (mode != .none) self.measured_hexagon = true;
            break :blk mode.name();
        } else if (self.prefill_count != 0) "cpu" else null;
        const tokens_per_s: ?f64 = if (model == .lfm3_text and (self.prefill_count != 0 or std.mem.startsWith(u8, name, "lfm3_text_decode")))
            @as(f64, @floatFromInt(metrics.tokens)) * std.time.ns_per_s / @as(f64, @floatFromInt(median))
        else
            null;
        const device = selectedDeviceTimes(lo, hi);
        const cpu_ns = if (lo.cpu_ns) |ns| midpoint(ns, hi.cpu_ns.?) else null;
        if (self.json) |json| {
            try json.write(.{
                .name = name,
                .status = "measured",
                .model = model,
                .backend = stage_backend,
                .median_ns = median,
                .tokens_per_s = tokens_per_s,
                .device = device,
                .cpu_ns = cpu_ns,
                .metrics = metrics,
                .rss_bytes = rss,
            });
        } else {
            var buffer: [512]u8 = undefined;
            var out = std.Io.Writer.fixed(&buffer);
            try out.print("bench={s} ns={d} statistic=median", .{ name, median });
            if (stage_backend) |backend| try out.print(" backend={s}", .{backend});
            if (model == .lfm3_text) {
                try out.print(" tokens={d} ffn_dtype={s}", .{ metrics.tokens, self.models.lfm3_text.?.dtype.? });
            }
            if (tokens_per_s) |rate| try out.print(" tokens_per_s={d:.3}", .{rate});
            if (device) |d| try out.print(" projection_us={d} ffn_us={d} attention_us={d}", .{ d.projection_us, d.ffn_us, d.attention_us });
            if (cpu_ns) |ns| try out.print(" cpu_ns={d}", .{ns});
            inline for (@typeInfo(@TypeOf(metrics)).@"struct".field_names) |key| {
                if (comptime (model == .lfm3_text and std.mem.eql(u8, key, "tokens"))) continue;
                const value = @field(metrics, key);
                const fmt = if (@typeInfo(@TypeOf(value)) == .pointer) "{s}" else "{}";
                try out.print(" " ++ key ++ "=" ++ fmt, .{value});
            }
            if (rss) |bytes| try out.print(" rss_bytes={d}", .{bytes});
            try out.writeByte('\n');
            try std.Io.File.stdout().writeStreamingAll(self.io, out.buffered());
        }
        self.measured += 1;
    }
};

fn modelPath(init: std.process.Init, key: []const u8) ?[]const u8 {
    const path = init.environ_map.get(key) orelse return null;
    return if (path.len == 0) null else path;
}

fn modelAsset(init: std.process.Init, comptime key: []const u8, use_hexagon: bool) !?omni.Asset {
    const packed_path = if (use_hexagon) init.environ_map.get(key ++ "_HMX") else null;
    const path = modelPath(init, key) orelse {
        if (packed_path != null) return error.PrepackRequiresModel;
        return null;
    };
    return .{ .path = path, .packed_path = packed_path };
}

fn rssBytes(io: std.Io) ?usize {
    if (@import("builtin").os.tag != .linux) return null;
    var buffer: [256]u8 = undefined;
    const statm = std.Io.Dir.cwd().readFile(io, "/proc/self/statm", &buffer) catch return null;
    var fields = std.mem.tokenizeAny(u8, statm, " \t\n");
    _ = fields.next(); // virtual pages
    const resident = std.fmt.parseInt(usize, fields.next() orelse return null, 10) catch return null;
    return std.math.mul(usize, resident, std.heap.pageSize()) catch return null;
}

fn checkFinite(values: []const f32) !void {
    for (values) |value| if (!std.math.isFinite(value)) return error.NonFinite;
}

fn benchTokenizer(b: *Bench, path: []const u8) !void {
    const load_begin = b.start("tokenizer_load");
    var tok = blk: {
        const source = try std.Io.Dir.cwd().readFileAlloc(b.io, path, allocator, .limited(tokenizer.max_model_bytes));
        defer allocator.free(source);
        break :blk try tokenizer.Tokenizer.init(allocator, source);
    };
    defer tok.deinit();
    try b.recordLoad(.tokenizer, (try b.elapsed(load_begin)).ns, null);
    var buffer: [prompt.len]u8 = undefined;
    for (b.times) |*ns| {
        const begin = b.start("tokenizer");
        const ids = try tok.encode(prompt);
        const decoded = try tok.decode(ids, &buffer);
        ns.* = try b.elapsed(begin);
        if (!std.mem.eql(u32, ids, &prompt_ids) or !std.mem.eql(u8, decoded, prompt)) return error.TokenizerMismatch;
    }
    try b.report("tokenizer", b.times, .tokenizer, .{ .operation = "encode_decode", .tokens = prompt_ids.len });
}

fn promptTokens(capacity: usize) ![]u32 {
    const tokens = try allocator.alloc(u32, capacity);
    tokens[0] = base_tokens[0];
    for (tokens[1..], 0..) |*token, i| token.* = prompt_ids[i % prompt_ids.len];
    return tokens;
}

fn benchPrefillSweep(b: *Bench) !void {
    b.current = "lfm3_text_prefill";
    const lengths = b.prefill_lengths[0..b.prefill_count];
    var capacity: usize = 0;
    for (lengths) |n| capacity = @max(capacity, n);
    var session = try b.resident.?.textSession(allocator, capacity, b.exec);
    defer session.deinit();
    const device = session.exec.hexagonBackend();
    if ((b.hexagon != .none) != (device != null)) return error.InconsistentBackend;
    const tokens = try promptTokens(capacity);
    defer allocator.free(tokens);
    const logits = try allocator.alloc(f32, b.resident.?.text.?.config.vocab_size);
    defer allocator.free(logits);

    for (lengths, 0..) |n, index| {
        const name = try b.formatStage("lfm3_text_prefill_{d}", .{n});
        b.current = name;
        const profiler = if (index + 1 == lengths.len) b.exec.profile else null;
        if (profiler) |p| try p.reserveProjections(session.prefillProjectionCount(n));
        for (b.times, 0..) |*sample, iteration| {
            session.reset();
            {
                const capture = if (iteration + 1 == b.times.len) profiler else null;
                if (capture) |p| p.beginCapture();
                defer if (capture) |p| p.endCapture();
                const begin = b.start(name);
                try session.prefill(tokens[0..n], logits);
                sample.* = try b.elapsed(begin);
            }
            if (device != null and sample.hexagon == .none) return error.NoHexagonWork;
            if (session.next_position != n) return error.UnexpectedPositionCount;
            try checkFinite(logits);
        }
        try b.report(name, b.times, .lfm3_text, .{ .tokens = n });
    }
}

fn benchText(b: *Bench) !void {
    b.current = "lfm3_text";
    const capacity = @max(base_tokens.len + b.decode_tokens, b.long_prefill + b.long_decode);
    var session = try b.resident.?.textSession(allocator, capacity, b.exec);
    defer session.deinit();
    const logits = try allocator.alloc(f32, b.resident.?.text.?.config.vocab_size);
    defer allocator.free(logits);
    const decode_times = try allocator.alloc(Sample, b.times.len);
    defer allocator.free(decode_times);
    for (b.times, decode_times) |*prefill_ns, *decode_ns| {
        session.reset();
        const prefill_start = b.start("lfm3_text_prefill");
        try session.prefill(&base_tokens, logits);
        prefill_ns.* = try b.elapsed(prefill_start);
        // Validate and select the greedy continuation outside both timings.
        const best = try text.greedyToken(logits);
        const decode_start = b.start("lfm3_text_decode");
        try session.forwardToken(best, base_tokens.len, logits);
        decode_ns.* = try b.elapsed(decode_start);
        try checkFinite(logits);
    }
    try b.report("lfm3_text_prefill", b.times, .lfm3_text, .{ .tokens = base_tokens.len });
    try b.report("lfm3_text_decode", decode_times, .lfm3_text, .{ .tokens = 1, .context_tokens = base_tokens.len });

    const tokens = try promptTokens(capacity);
    defer allocator.free(tokens);

    // Match llama-bench's fixed-ID generation scope separately from greedy sampling.
    inline for (.{ false, true }) |greedy| {
        const loop_stage = if (greedy) "lfm3_text_decode_loop_greedy" else "lfm3_text_decode_loop";
        b.current = loop_stage;
        for (b.times) |*ns| {
            session.reset();
            try session.prefill(&base_tokens, logits);
            const begin = b.start(loop_stage);
            for (0..b.decode_tokens) |step| {
                const position = base_tokens.len + step;
                const next_token = if (greedy) try text.greedyToken(logits) else tokens[position];
                try session.forwardToken(next_token, position, logits);
            }
            ns.* = try b.elapsed(begin);
            try checkFinite(logits);
        }
        try b.report(loop_stage, b.times, .lfm3_text, .{ .tokens = b.decode_tokens, .context_tokens = base_tokens.len });
    }

    const long_tokens = tokens[0..b.long_prefill];
    if (b.exec.profile) |p| try p.reserveProjections(session.prefillProjectionCount(long_tokens.len));
    // Pair each long prefill with its optional decode, just like the short
    // prompt above. Reuse the two sample buffers and keep setup off the decode clock.
    for (b.times, decode_times, 0..) |*prefill_ns, *decode_ns, iteration| {
        session.reset();
        {
            const capture = if (iteration >= b.warmup) b.exec.profile else null;
            if (capture) |p| p.beginCapture();
            defer if (capture) |p| p.endCapture();
            const begin = b.start("lfm3_text_prefill_long");
            try session.prefill(long_tokens, logits);
            prefill_ns.* = try b.elapsed(begin);
        }
        b.long_prefill_top_token = try text.greedyToken(logits);
        if (b.long_decode != 0) {
            const decode_start = b.start(long_decode_stage);
            for (0..b.long_decode) |step| {
                const position = long_tokens.len + step;
                try session.forwardToken(tokens[position], position, logits);
            }
            decode_ns.* = try b.elapsed(decode_start);
            try checkFinite(logits);
        }
    }
    try b.report("lfm3_text_prefill_long", b.times, .lfm3_text, .{ .tokens = long_tokens.len });
    if (b.long_decode != 0) try b.report(long_decode_stage, decode_times, .lfm3_text, .{
        .tokens = b.long_decode,
        .context_tokens = long_tokens.len,
        .prefill_tokens = long_tokens.len,
    });
}

const AudioShape = struct {
    samples: usize,
    frames: usize,
    positions: usize,
};

fn audioShape(seconds: u8) AudioShape {
    const samples = @as(usize, seconds) * mel.sample_rate_hz;
    const frame_count = mel.frameCount(samples) catch unreachable;
    return .{
        .samples = samples,
        .frames = frame_count,
        .positions = audio.positionCount(frame_count),
    };
}

fn speechFrameCount(seconds: u8) usize {
    const samples = @as(usize, seconds) * codec.sample_rate_hz;
    return samples / codec.samples_per_frame + @intFromBool(samples % codec.samples_per_frame != 0);
}

fn fillPcm(pcm: []f32) void {
    const step: f32 = 2.0 * std.math.pi * 440.0 / @as(f32, mel.sample_rate_hz);
    for (pcm, 0..) |*x, i| x.* = 0.25 * @sin(step * @as(f32, @floatFromInt(i)));
}

fn benchMelDuration(b: *Bench, tables: *const mel.Tables, seconds: u8) !void {
    const shape = audioShape(seconds);
    const pcm = try allocator.alloc(f32, shape.samples);
    defer allocator.free(pcm);
    const output = try allocator.alloc(f32, shape.frames * mel.mel_bins);
    defer allocator.free(output);
    fillPcm(pcm);
    const name = try b.formatStage("mel_{d}s", .{seconds});
    var features: mel.Features = undefined;
    for (b.times) |*ns| {
        const begin = b.start(name);
        features = try mel.extract(tables, .{}, pcm, output);
        ns.* = try b.elapsed(begin);
        if (features.frames != shape.frames) return error.UnexpectedFrameCount;
        try checkFinite(features.values);
    }
    try b.report(name, b.times, null, .{
        .audio_seconds = seconds,
        .samples = shape.samples,
        .frames = shape.frames,
        .positions = shape.positions,
    });
}

fn benchAudio(b: *Bench, features: mel.Features) !void {
    b.current = "lfm3_audio";
    var session = try b.resident.?.audioSession(allocator, features.frames, b.exec);
    defer session.deinit();
    const count = audio.positionCount(features.frames);
    const output = try allocator.alloc(f32, count * audio.embedding_length);
    defer allocator.free(output);
    for (b.times) |*ns| {
        const begin = b.start("lfm3_audio");
        const encoded = try session.encode(features, output);
        ns.* = try b.elapsed(begin);
        if (encoded.positions != count) return error.UnexpectedPositionCount;
        try checkFinite(encoded.values);
    }
    try b.report("lfm3_audio", b.times, .lfm3_audio, .{ .frames = features.frames, .positions = count });
}

fn benchAudioDuration(b: *Bench, tables: *const mel.Tables, seconds: u8, keep_output: bool) !?[]f32 {
    const audio_name = try b.formatStage("lfm3_audio_{d}s", .{seconds});
    b.current = audio_name;
    const shape = audioShape(seconds);
    const pcm = try allocator.alloc(f32, shape.samples);
    defer allocator.free(pcm);
    const feature_values = try allocator.alloc(f32, shape.frames * mel.mel_bins);
    defer allocator.free(feature_values);
    const output = try allocator.alloc(f32, shape.positions * audio.embedding_length);
    errdefer allocator.free(output);
    fillPcm(pcm);
    const duration_features = try mel.extract(tables, .{}, pcm, feature_values);
    if (duration_features.frames != shape.frames) return error.UnexpectedFrameCount;
    try checkFinite(duration_features.values);

    var session = try b.resident.?.audioSession(allocator, duration_features.frames, b.exec);
    defer session.deinit();
    for (b.times) |*ns| {
        const begin = b.start(audio_name);
        const encoded = try session.encode(duration_features, output);
        ns.* = try b.elapsed(begin);
        if (encoded.positions != shape.positions) return error.UnexpectedPositionCount;
        try checkFinite(encoded.values);
    }
    try b.report(audio_name, b.times, .lfm3_audio, .{
        .audio_seconds = seconds,
        .samples = shape.samples,
        .frames = shape.frames,
        .positions = shape.positions,
    });
    if (!keep_output) {
        allocator.free(output);
        return null;
    }
    return output;
}

fn benchAudioSweep(b: *Bench, tables: *const mel.Tables, features: mel.Features, keep_outputs: bool, outputs: *[7]?[]f32) !void {
    try benchAudio(b, features);
    for (b.audio_seconds[0..b.audio_count], 0..) |seconds, index| {
        outputs[index] = try benchAudioDuration(b, tables, seconds, keep_outputs);
    }
}

// Only cached audio rows enter the text prefill timing.
fn benchCombinedAudio(b: *Bench, outputs: *const [7]?[]f32) !void {
    b.current = "lfm3_text_prefill_audio";
    var max_positions: usize = 0;
    for (b.audio_seconds[0..b.audio_count]) |seconds| {
        max_positions = @max(max_positions, audioShape(seconds).positions);
    }
    const capacity = audio_prefix.len + max_positions + audio_suffix.len;
    var session = try b.resident.?.textSession(allocator, capacity, b.exec);
    defer session.deinit();
    const logits = try allocator.alloc(f32, b.resident.?.text.?.config.vocab_size);
    defer allocator.free(logits);
    for (b.audio_seconds[0..b.audio_count], 0..) |seconds, index| {
        const shape = audioShape(seconds);
        const embeddings = outputs[index] orelse return error.MissingAudioProjection;
        if (embeddings.len != shape.positions * audio.embedding_length) return error.InvalidAudioProjection;
        const prefill_name = try b.formatStage("lfm3_text_prefill_audio_{d}s", .{seconds});
        for (b.times) |*ns| {
            session.reset();
            const begin = b.start(prefill_name);
            try session.prefillAudio(&audio_prefix, embeddings, &audio_suffix, logits);
            ns.* = try b.elapsed(begin);
            try checkFinite(logits);
        }
        try b.report(prefill_name, b.times, .lfm3_text, .{
            .tokens = audio_prefix.len + audio_suffix.len,
            .audio_seconds = seconds,
            .audio_positions = shape.positions,
            .total_positions = audio_prefix.len + shape.positions + audio_suffix.len,
        });
    }
}

fn benchDepth(b: *Bench) !void {
    b.current = "lfm3_depth";
    var session = try b.resident.?.depthSession(allocator, b.exec);
    defer session.deinit();
    var hidden: [depth.embedding_length]f32 = undefined;
    fillInput(&hidden);
    const codes: depth.Codes = @splat(0);
    const mask: depth.Mask = @splat(0);
    var logits: depth.Logits = undefined;
    for (b.times) |*ns| {
        const begin = b.start("lfm3_depth_pass");
        try session.pass(&hidden, &codes, &mask, &logits);
        ns.* = try b.elapsed(begin);
        for (&logits) |*row| try checkFinite(row);
    }
    try b.report("lfm3_depth_pass", b.times, .lfm3_depth, .{ .codebooks = depth.codebooks, .revealed = 0 });

    const revealed: depth.Codes = frame;
    for (b.times) |*ns| {
        const begin = b.start("lfm3_depth_feedback");
        try session.feedback(&revealed, &hidden);
        ns.* = try b.elapsed(begin);
        try checkFinite(&hidden);
    }
    try b.report("lfm3_depth_feedback", b.times, .lfm3_depth, .{ .codebooks = depth.codebooks });
}

fn benchCodec(b: *Bench) !void {
    b.current = "liquid_codec";
    var session = try b.resident.?.codecSession(allocator, b.exec);
    defer session.deinit();
    const codes: codec.Codes12 = frame;
    var pcm: [2 * codec.samples_per_frame]f32 = undefined;
    for (b.times) |*ns| {
        const begin = b.start("liquid_codec");
        const first = try session.decodeFrame(codes, &pcm);
        const second = try session.decodeFrame(codes, pcm[first..]);
        const tail = try session.flush(pcm[first + second ..]);
        ns.* = try b.elapsed(begin);
        if (first != codec.first_frame_samples or second != codec.samples_per_frame or tail != codec.tail_samples) return error.UnexpectedSampleCount;
        try checkFinite(&pcm);
    }
    try b.report("liquid_codec", b.times, .liquid_codec, .{ .frames = 2, .flush = true, .samples = pcm.len });
}

fn benchSpeech(b: *Bench) !void {
    b.current = "lfm3_speech_output";
    var depth_session = try b.resident.?.depthSession(allocator, b.exec);
    defer depth_session.deinit();
    var codec_session = try b.resident.?.codecSession(allocator, b.exec);
    defer codec_session.deinit();
    for (b.audio_seconds[0..b.audio_count]) |seconds| {
        try benchSpeechDuration(b, &depth_session, &codec_session, seconds);
    }
}

// Deterministic speech-output duration loop over the real depth and codec
// models: for each 80 ms frame, run the three MaskGIT depth passes (12
// codebooks, fixed {4,4,4} reveal schedule) with fixed valid codes, derive
// the next synthetic hidden row via depth feedback, synthesize PCM with the
// codec, and flush the final codec tail. No logit sampling, RNG shuffle,
// repetition penalty or EOS stopping is exercised, so runs are deterministic.
// It does not include text backbone conditioning: the initial hidden row is a
// fixed synthetic input and subsequent rows come from depth feedback.
// Playback queues, sampling and tokenizer/backbone work are excluded.
fn benchSpeechDuration(b: *Bench, depth_session: *depth.Session, codec_session: *codec.Session, seconds: u8) !void {
    const stage_name = try b.formatStage("lfm3_speech_output_{d}s", .{seconds});
    b.current = stage_name;
    const frame_count = speechFrameCount(seconds);
    const sample_count = frame_count * codec.samples_per_frame;
    const pcm = try allocator.alloc(f32, sample_count);
    defer allocator.free(pcm);
    var hidden: [depth.embedding_length]f32 = undefined;
    var initial_hidden: [depth.embedding_length]f32 = undefined;
    fillInput(&initial_hidden);
    const codes: depth.Codes = frame;
    const codec_codes: codec.Codes12 = frame;
    var logits: depth.Logits = undefined;
    for (b.times) |*ns| {
        depth_session.reset();
        codec_session.reset();
        @memcpy(&hidden, &initial_hidden);
        const begin = b.start(stage_name);
        var offset: usize = 0;
        for (0..frame_count) |frame_index| {
            var mask: depth.Mask = @splat(0);
            var revealed: usize = 0;
            for (graph.depth.maskgit_schedule) |count| {
                try depth_session.pass(&hidden, &codes, &mask, &logits);
                const end = revealed + count;
                for (revealed..end) |cb| mask[cb] = 1;
                revealed = end;
            }
            try depth_session.feedback(&codes, &hidden);
            const written = try codec_session.decodeFrame(codec_codes, pcm[offset..]);
            const expected: usize = if (frame_index == 0) codec.first_frame_samples else codec.samples_per_frame;
            if (written != expected) return error.UnexpectedSampleCount;
            offset += written;
        }
        const tail = try codec_session.flush(pcm[offset..]);
        if (tail != codec.tail_samples) return error.UnexpectedSampleCount;
        offset += tail;
        ns.* = try b.elapsed(begin);
        if (offset != sample_count) return error.UnexpectedSampleCount;
        for (&logits) |*row| try checkFinite(row);
        try checkFinite(&hidden);
        try checkFinite(pcm[0..offset]);
    }
    try b.report(stage_name, b.times, null, .{
        .audio_seconds = seconds,
        .frames = frame_count,
        .positions = frame_count,
        .samples = sample_count,
        .tail_samples = codec.tail_samples,
        .codebooks = depth.codebooks,
        .maskgit_passes = graph.depth.maskgit_schedule.len,
        .depth_dtype = b.models.lfm3_depth.?.dtype.?,
        .codec_dtype = b.models.liquid_codec.?.dtype.?,
    });
}

fn fillInput(values: []f32) void {
    for (values, 0..) |*x, i| x.* = (@as(f32, @floatFromInt(i % 31)) - 15.0) / 16.0;
}

const ProductPath = enum { matmul, batch };

fn benchProduct(b: *Bench, comptime dtype: engine.tensor.DataType, comptime n: usize) !void {
    const shape: engine.kernels.Shape = .{ .m = 256, .k = 2048, .n = n };
    try benchShapedProduct(b, dtype, shape, if (n == 1) "_matvec" else "_matmul", .matmul);
}

fn benchShapes(b: *Bench) !void {
    inline for ([_]ProductPath{ .matmul, .batch }) |path| {
        const counts = [_]usize{ 1, if (path == .batch) 9 else 8, 16 };
        inline for (.{ .{ 2048, 2048 }, .{ 7680, 2048 }, .{ 2048, 7680 } }) |dims| {
            inline for (counts) |n| {
                if (path == .batch and n == 1 and dims[0] != dims[1]) continue;
                const shape: engine.kernels.Shape = .{ .m = dims[0], .k = dims[1], .n = n };
                const suffix = std.fmt.comptimePrint("_{d}x{d}x{d}", .{ shape.m, shape.k, shape.n });
                inline for (.{ .Q8_0, .Q4_0 }) |dtype| try benchShapedProduct(b, dtype, shape, suffix, path);
            }
        }
    }
}

fn benchShapedProduct(b: *Bench, comptime dtype: engine.tensor.DataType, comptime shape: engine.kernels.Shape, comptime suffix: []const u8, comptime path: ProductPath) !void {
    const prefix = switch (dtype) {
        .Q8_0 => "q8_0",
        .Q4_0 => "q4_0",
        .Q6_K => "q6_k",
        .F32 => "f32",
        else => unreachable,
    };
    const name = (if (path == .batch) "batch_" else "") ++ prefix ++ suffix;
    const Weight = if (dtype == .F32) f32 else u8;
    b.current = name;
    const stride = if (dtype == .F32) shape.k else try engine.quant.Layout(dtype).rowBytes(shape.k);
    const weights = try allocator.alloc(Weight, shape.m * stride);
    defer allocator.free(weights);
    if (dtype == .F32) {
        fillInput(weights);
    } else {
        const scale: usize = if (dtype == .Q6_K) 208 else 0;
        for (weights, 0..) |*byte, i| byte.* = switch (i % engine.quant.Layout(dtype).block_bytes) {
            scale => 0,
            scale + 1 => 0x28, // little-endian binary16 scale 1/32
            else => @truncate(i),
        };
    }
    try b.finishWeights(measureProduct(b, dtype, name, weights, shape, path));
}

fn measureProduct(b: *Bench, comptime dtype: engine.tensor.DataType, name: []const u8, weights: anytype, comptime shape: engine.kernels.Shape, comptime path: ProductPath) !void {
    var input: [shape.k * shape.n]f32 = undefined;
    var output: [shape.m * shape.n]f32 = undefined;
    fillInput(&input);
    // Keep Batch on the native CPU projection path even in accelerator runs.
    const batch = if (path == .batch) try allocator.create(engine.kernels.Batch(16, 7680)) else {};
    defer if (path == .batch) allocator.destroy(batch);
    const exec: engine.kernels.Execution = .{ .pool = b.exec.pool, .model_precision = .native };
    const matrix = .{ .dtype = dtype, .data = weights };
    const product = switch (dtype) {
        .Q8_0 => engine.kernels.matmulQ8_0,
        .Q4_0 => engine.kernels.matmulQ4_0,
        .Q6_K => engine.kernels.matmulQ6_K,
        .F32 => engine.kernels.matmulF32,
        else => unreachable,
    };
    for (b.times) |*ns| {
        const begin = b.start(name);
        if (path == .batch) {
            try batch.project(exec, shape.n, matrix, &input, &output);
        } else {
            try product(b.exec, weights, &input, &output, shape);
        }
        ns.* = try b.elapsed(begin);
        try checkFinite(&output);
    }
    try b.report(name, b.times, null, shape);
}
