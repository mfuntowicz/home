//! CPU stage benchmark: --warmup 1 --iterations 3 --threads 4.
//! Opt into Q8_0 cDSP products with --q8-npu. Set DSP_LIBRARY_PATH to
//! the trusted directory containing libhome_q8_skel.so before launch.
//! --hmx-q4 / --hmx-q8 use libhome_hmx_probe.so for approximate long prefill.
//! --gpu requires hardware Vulkan; --gpu-software permits a CPU ICD for
//! validation. No benchmark silently falls back on accelerator failure.
//! Set HOME_LFM3_BACKBONE, HOME_LFM3_MMPROJ and/or HOME_LFM3_TOKENIZER
//! to local model files. Unset paths skip only the dependent stages.
//! Use --json for a single record consumable by tools/ai/bench_compare.py.
//! --profile-out PATH records the last timed long text prefill and actual
//! HMX packs across all loads of the same backbone.
const std = @import("std");
const engine = @import("engine");
const hexagon = engine.kernels.hexagon;
const hmx = engine.kernels.hmx;
const vulkan = engine.vulkan;
const tokenizer = engine.tokenizer;
const text = engine.lfm3_text;
const mel = engine.mel;
const audio = engine.lfm3_audio;
const depth = engine.lfm3_depth;
const codec = engine.liquid_codec;
const omni = engine.lfm3_omni_config;
const allocator = std.heap.smp_allocator;
// Covers the pinned Q8_0 text working set, including the 281.25 MiB
// HVX-packed output projection, without repeated repacking.
const default_cache_mb = 2048;
const max_cache_mb = hexagon.max_cache_bytes >> 20;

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
    profile_out: ?[]const u8 = null,
    hmx_dtype: ?engine.tensor.DataType = null,
    hmx_prepack_ns: ?u64 = null,
    long_prefill_top_token: ?u32 = null,
    audio_seconds: [7]u8 = @splat(0),
    audio_count: usize = 0,
    times: []u64 = undefined,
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
        var q8_npu = false;
        var pre_map = false;
        var gpu = false;
        var gpu_config: vulkan.Config = .{};
        var gpu_options = false;
        var matmul = false;
        var shapes = false;
        var cache_mb: ?usize = null;
        var q8_threads: ?u8 = null;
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
            if (std.mem.eql(u8, arg, "--q8-npu")) {
                q8_npu = true;
                continue;
            }
            if (std.mem.eql(u8, arg, "--hmx-q4") or std.mem.eql(u8, arg, "--hmx-q8")) {
                const dtype: engine.tensor.DataType = if (std.mem.eql(u8, arg, "--hmx-q4")) .Q4_0 else .Q8_0;
                if (self.hmx_dtype != null and self.hmx_dtype != dtype) return error.ConflictingAccelerators;
                self.hmx_dtype = dtype;
                continue;
            }
            if (std.mem.eql(u8, arg, "--q8-pre-map")) {
                pre_map = true;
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
            if (std.mem.eql(u8, arg, "--q8-cache-mb")) {
                const value = args.next() orelse return error.MissingValue;
                const mb = std.fmt.parseInt(usize, value, 10) catch return error.InvalidQ8CacheMB;
                if (mb == 0 or mb > max_cache_mb) return error.InvalidQ8CacheMB;
                cache_mb = mb;
                continue;
            }
            if (std.mem.eql(u8, arg, "--q8-threads")) {
                const value = args.next() orelse return error.MissingValue;
                const threads = std.fmt.parseInt(u8, value, 10) catch return error.InvalidQ8Threads;
                if (threads > 4) return error.InvalidQ8Threads;
                q8_threads = threads;
                continue;
            }
            const option = if (std.mem.eql(u8, arg, "--warmup"))
                &self.warmup
            else if (std.mem.eql(u8, arg, "--iterations"))
                &self.iterations
            else if (std.mem.eql(u8, arg, "--threads"))
                &self.threads
            else if (std.mem.eql(u8, arg, "--decode-tokens"))
                &self.decode_tokens
            else if (std.mem.eql(u8, arg, "--long-prefill"))
                &self.long_prefill
            else if (std.mem.eql(u8, arg, "--long-decode"))
                &self.long_decode
            else
                return error.UnknownOption;
            const value = args.next() orelse return error.MissingValue;
            option.* = try std.fmt.parseInt(u16, value, 10);
        }
        if (help) {
            const usage = std.fmt.comptimePrint(
                \\Options: --warmup N (1) --iterations N (3) --threads N (4) --no-placement --json
                \\         --q8-npu [--q8-cache-mb N] [--q8-pre-map] [--q8-threads N]
                \\           (q8 cache 1..{d} MiB, default {d}; q8 threads 0..4, default 0 auto; adds q8_0_native_matvec/matmul)
                \\         --hmx-q4 | --hmx-q8 (approximate W8A8 for matching text weights, >= {d} tokens)
                \\           set DSP_LIBRARY_PATH to the directory containing libhome_hmx_probe.so
                \\           e.g. --hmx-q4 --long-prefill 512; short prompts and decode remain on CPU
                \\           hmx_prepack_ns is per text model, summed across model loads in JSON
                \\         --gpu [--gpu-cache-mb N] [--gpu-timeout-ms N] (Vulkan hardware only)
                \\         --gpu-software permits a software ICD when no GPU is visible
                \\         --matmul adds Q8_0, Q4_0, Q6_K and F32 256x2048x8 products
                \\         --shapes adds Q8_0/Q4_0 projections at 2048x2048, 7680x2048 and 2048x7680
                \\           matmul n=1,8,16; native CPU Batch n=9,16 plus 2048x2048x1
                \\         --decode-tokens N (32, 1..{d}) after 9 tokens: lfm3_text_decode_loop (fixed IDs)
                \\           and lfm3_text_decode_loop_greedy (finite check and argmax)
                \\         --long-prefill P (32, 1..{d}) tokens for lfm3_text_prefill_long
                \\         --profile-out PATH writes the last timed long prefill to separate JSON
                \\           (requires HOME_LFM3_BACKBONE; HMX requires profiling method 14)
                \\         --long-decode N (0, 0..{d}, P + N <= {d}) adds lfm3_text_decode_after_prefill
                \\           (fixed IDs after P tokens; prefill excluded from timing)
                \\         --audio-seconds-list D1,D2,.. (optional, each 1..7; default none) adds
                \\           mel_<D>s, lfm3_audio_<D>s, lfm3_text_prefill_audio_<D>s (text model
                \\           over cached audio rows), and lfm3_speech_output_<D>s (nominal seconds,
                \\           rounded up to complete 80 ms codec frames; exact samples in metrics)
                \\For Q8_0 cDSP: set DSP_LIBRARY_PATH to the directory containing libhome_q8_skel.so
                \\Optional files: HOME_LFM3_BACKBONE HOME_LFM3_MMPROJ HOME_LFM3_TOKENIZER
            , .{ max_cache_mb, default_cache_mb, engine.kernels.hmx_min_tokens, max_decode_tokens, text.max_seq, max_decode_tokens, text.max_seq });
            if (self.json == null) return self.line("{s}", .{usage});
            try json.write(.{ .schema_version = 1, .help = usage });
            try out.writeByte('\n');
            return std.Io.File.stdout().writeStreamingAll(self.io, out.buffered());
        }
        if (self.iterations == 0) return error.InvalidIterations;
        if (self.decode_tokens == 0 or self.decode_tokens > max_decode_tokens) return error.InvalidDecodeTokens;
        if (self.long_prefill == 0 or self.long_prefill > text.max_seq) return error.InvalidLongPrefill;
        if (self.long_decode > max_decode_tokens or self.long_decode > text.max_seq - self.long_prefill) return error.InvalidLongDecode;
        if (cache_mb != null and !q8_npu) return error.Q8CacheRequiresQ8Npu;
        if (pre_map and !q8_npu) return error.PreMapRequiresQ8Npu;
        if (q8_threads != null and !q8_npu) return error.Q8ThreadsRequiresQ8Npu;
        if (gpu_options and !gpu) return error.GpuOptionRequiresGpu;
        if ((gpu and q8_npu) or (self.hmx_dtype != null and (gpu or q8_npu))) return error.ConflictingAccelerators;
        const backbone_path = modelPath(init, "HOME_LFM3_BACKBONE");
        var profiler: engine.kernels.profile.Profiler = .{ .allocator = allocator, .io = self.io };
        if (self.profile_out != null) {
            if (backbone_path == null) return error.ProfileRequiresBackbone;
            self.exec.profile = &profiler;
        }
        defer if (self.profile_out != null) {
            self.exec.profile = null;
            profiler.deinit();
        };
        try self.pool.initConfig(self.io, .{ .threads = self.threads, .placement = placement });
        defer self.pool.deinit();
        self.exec.pool = &self.pool;
        const config: hexagon.Config = .{
            .mode = .hvx128,
            .cache_bytes = (cache_mb orelse default_cache_mb) << 20,
            .timeout_ms = 30_000,
            .pre_map = pre_map,
            .threads = q8_threads orelse 0,
        };
        var backend: hexagon.Backend = .{};
        if (q8_npu) {
            self.current = "--q8-npu open cDSP (check libcdsprpc.so.1 and DSP_LIBRARY_PATH for libhome_q8_skel.so)";
            backend = try hexagon.Backend.open(config);
            self.exec.q8_backend = &backend;
        }
        errdefer if (self.exec.q8_backend) |q8| q8.close() catch {};
        var hmx_backend: hmx.Backend = .{};
        if (self.hmx_dtype != null) {
            self.current = "HMX open cDSP (check libcdsprpc.so.1 and DSP_LIBRARY_PATH for libhome_hmx_probe.so)";
            hmx_backend = try hmx.Backend.open(.{ .profiler = self.exec.profile });
            self.exec.hmx_backend = &hmx_backend;
        }
        errdefer if (self.exec.hmx_backend) |accelerator| accelerator.close() catch {};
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
        else if (self.hmx_dtype) |dtype|
            (if (dtype == .Q4_0) "cpu+hmx-w8a8-q4" else "cpu+hmx-w8a8-q8")
        else if (q8_npu) "cpu+q8-cdsp" else "cpu";
        const caps = backend.capabilities();
        const q8_effective_threads = backend.effectiveThreads();
        self.current = "benchmark setup";
        self.times = try allocator.alloc(u64, self.warmup + self.iterations);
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
            if (caps) |capabilities| try writeFields(&json, .{
                .q8_npu = .{
                    .mode = config.mode,
                    .threads = config.threads,
                    .effective_threads = q8_effective_threads,
                    .cache_bytes = config.cache_bytes,
                    .timeout_ms = config.timeout_ms,
                    .pre_map = config.pre_map,
                    .capabilities = capabilities,
                },
            });
            if (gpu_caps) |capabilities| try writeFields(&json, .{
                .gpu = .{ .config = gpu_config, .capabilities = capabilities },
            });
            try json.objectField("stages");
            try json.beginArray();
        } else {
            try self.line("LFM3-Omni backend={s} threads={d} warmup={d} iterations={d} placement={s}", .{
                backend_name,                                                                                                   self.threads, self.warmup, self.iterations,
                if (self.pool.placementApplied()) "highest_capacity" else if (placement == .default) "default" else "fallback",
            });
            if (caps) |capabilities| try self.line("q8_mode={s} q8_threads={d} q8_effective_threads={d} cache_bytes={d} timeout_ms={d} pre_map={} unsigned_pd={} hvx128_units={d} async_invoke_supported={} static_mapping_supported={}", .{
                @tagName(config.mode),     config.threads,            q8_effective_threads,        config.cache_bytes, config.timeout_ms, config.pre_map, capabilities.unsigned_pd,
                capabilities.hvx128_units, capabilities.async_invoke, capabilities.static_mapping,
            });
            if (gpu_caps) |info| try self.line("vulkan_device={s} software={} vendor={x} device={x} api={x} driver={x} queue={d} cache_bytes={d} timeout_ms={d}", .{
                info.device_name, info.software, info.vendor_id, info.device_id, info.api_version, info.driver_version, info.queue_family, gpu_config.cache_bytes, gpu_config.timeout_ms,
            });
        }

        // Each stage releases its own mapping before opening the next one.
        // The backbone is loaded locally for text stages, then released for
        // mel/audio measurements. Combined audio prefill loads the text model
        // only after audio-duration timings, reading cached projected rows.
        if (modelPath(init, "HOME_LFM3_TOKENIZER")) |path| {
            try benchTokenizer(self, path);
        } else try self.skip("HOME_LFM3_TOKENIZER", &.{"tokenizer"});

        const mmproj_path = modelPath(init, "HOME_LFM3_MMPROJ");
        if (backbone_path) |path| {
            var model = try self.load(text.Model, .lfm3_text, path);
            defer model.deinit();
            try self.finishWeights(benchText(self, &model));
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

        if (mmproj_path) |path| {
            if (self.audio_count == 0) {
                try self.benchModel(audio.Model, .lfm3_audio, path, benchAudio, .{features});
                try self.benchModel(depth.Model, .lfm3_depth, path, benchDepth, .{});
                try self.benchModel(codec.Model, .liquid_codec, path, benchCodec, .{});
            } else {
                {
                    var audio_outputs: [7]?[]f32 = .{ null, null, null, null, null, null, null };
                    defer {
                        for (&audio_outputs) |*output| {
                            if (output.*) |values| allocator.free(values);
                        }
                    }
                    {
                        var audio_model = try self.load(audio.Model, .lfm3_audio, path);
                        defer audio_model.deinit();
                        try self.finishWeights(benchAudioSweep(self, &audio_model, &tables, features, backbone_path != null, &audio_outputs));
                    }
                    if (backbone_path) |text_path| {
                        var text_model = try self.load(text.Model, .lfm3_text, text_path);
                        defer text_model.deinit();
                        try self.finishWeights(benchCombinedAudio(self, &text_model, &audio_outputs));
                    }
                }
                {
                    var depth_model = try self.load(depth.Model, .lfm3_depth, path);
                    defer depth_model.deinit();
                    try self.finishWeights(benchDepth(self, &depth_model));
                    {
                        var codec_model = try self.load(codec.Model, .liquid_codec, path);
                        defer codec_model.deinit();
                        try self.finishWeights(benchCodec(self, &codec_model));
                        try self.finishWeights(benchSpeech(self, &depth_model, &codec_model));
                    }
                }
            }
        } else {
            try self.skip("HOME_LFM3_MMPROJ", &.{ "lfm3_audio", "lfm3_depth_pass", "lfm3_depth_feedback", "liquid_codec" });
            for (self.audio_seconds[0..self.audio_count]) |d| {
                var stage_buffer: [48]u8 = undefined;
                try self.skipOne("HOME_LFM3_MMPROJ", try std.fmt.bufPrint(&stage_buffer, "lfm3_audio_{d}s", .{d}));
                try self.skipOne("HOME_LFM3_MMPROJ", try std.fmt.bufPrint(&stage_buffer, "lfm3_speech_output_{d}s", .{d}));
                if (backbone_path != null) {
                    try self.skipOne("HOME_LFM3_MMPROJ", try std.fmt.bufPrint(&stage_buffer, "lfm3_text_prefill_audio_{d}s", .{d}));
                }
            }
        }
        try benchProduct(self, .Q8_0, 1);
        try benchProduct(self, .Q4_0, 1);
        if (matmul) {
            inline for (.{ .Q8_0, .Q4_0, .Q6_K, .F32 }) |dtype| try benchProduct(self, dtype, 8);
        }
        if (shapes) try benchShapes(self);
        if (q8_npu) {
            try benchNativeProduct(self, 1);
            try benchNativeProduct(self, 8);
        }
        if (self.exec.gpu_backend) |vk| {
            self.current = "gpu_close";
            try vk.close();
            self.exec.gpu_backend = null;
        }
        if (self.exec.q8_backend) |q8| {
            self.current = "q8_npu_close";
            self.exec.q8_backend = null;
            try q8.close();
        }
        if (self.exec.hmx_backend) |accelerator| {
            self.current = "hmx_close";
            self.exec.hmx_backend = null;
            try accelerator.close();
        }
        // Only benchText captures prefill timings. Wait for any combined-audio
        // reload of the same backbone before exporting its conversion history.
        if (self.profile_out) |path| {
            self.current = "profile_out";
            try profiler.writeJson(path);
        }
        if (self.json != null) {
            self.current = "json";
            try json.endArray();
            try writeFields(&json, .{
                .models = self.models,
                .hmx_prepack_ns = self.hmx_prepack_ns,
                .long_prefill_top_token = self.long_prefill_top_token,
                .summary = .{ .measured = self.measured, .skipped = self.skipped, .statistic = "median" },
            });
            try json.endObject();
            try out.writeByte('\n');
            try std.Io.File.stdout().writeStreamingAll(self.io, out.buffered());
        } else try self.line("SUMMARY measured={d} skipped={d} statistic=median iterations={d}", .{ self.measured, self.skipped, self.iterations });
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

    fn start(self: *Bench, stage: []const u8) std.Io.Timestamp {
        self.current = stage;
        return std.Io.Clock.awake.now(self.io);
    }

    fn elapsed(self: *const Bench, begin: std.Io.Timestamp) !u64 {
        const ns = begin.durationTo(std.Io.Clock.awake.now(self.io)).nanoseconds;
        return std.math.cast(u64, ns) orelse error.InvalidClock;
    }

    /// The model owns one immutable packed cache. Idempotent enable requests
    /// add no bytes and are not conversions.
    fn packHmxWeights(model: *text.Model) !usize {
        const before = model.hmxPackedBytes();
        try model.enableHmxW8(allocator);
        return model.hmxPackedBytes() - before;
    }

    fn prepackHmx(self: *Bench, model: *text.Model, tokens: usize) !void {
        const dtype = self.hmx_dtype orelse return;
        self.current = "hmx_prepack";
        if (model.layers[0].up.dtype != dtype) return error.HmxWeightTypeMismatch;
        if (tokens < engine.kernels.hmx_min_tokens) return;
        const begin = self.start("hmx_prepack");
        const bytes = try packHmxWeights(model);
        if (bytes == 0) return;
        const ns = try self.elapsed(begin);
        if (self.exec.profile) |p| try p.recordConversion(bytes, ns);
        self.hmx_prepack_ns = (self.hmx_prepack_ns orelse 0) + ns;
        if (self.json == null) try self.line("hmx_prepack_ns={d}", .{ns});
    }

    fn load(self: *Bench, comptime T: type, comptime stage: ModelStage, path: []const u8) !T {
        const name = @tagName(stage);
        const begin = self.start(name ++ "_load");
        var model = if (T == tokenizer.Tokenizer) blk: {
            const source = try std.Io.Dir.cwd().readFileAlloc(self.io, path, allocator, .limited(tokenizer.max_model_bytes));
            defer allocator.free(source);
            break :blk try T.init(allocator, source);
        } else try T.init(allocator, self.io, path, .{});
        errdefer model.deinit();
        const ns = try self.elapsed(begin);
        @field(self.models, name) = .{
            .load_ns = ns,
            .dtype = switch (stage) {
                .tokenizer => null,
                .lfm3_text => @tagName(model.layers[0].up.dtype),
                .lfm3_audio => @tagName(model.pre_encode.weight.dtype),
                .lfm3_depth => @tagName(model.out_embd.dtype),
                .liquid_codec => @tagName(model.input.weight.dtype),
            },
        };
        if (self.json == null) try self.line("load={s} ns={d}", .{ name, ns });
        self.current = name;
        return model;
    }

    fn benchModel(self: *Bench, comptime T: type, comptime stage: ModelStage, path: []const u8, comptime measure: anytype, args: anytype) !void {
        var model = try self.load(T, stage, path);
        defer model.deinit();
        try self.finishWeights(@call(.auto, measure, .{ self, &model } ++ args));
    }

    // Clear on success and on failure, before the owning defer releases the
    // mapping. Preserve the measurement error if it also disabled the backend.
    fn finishWeights(self: *Bench, result: anytype) !void {
        const cleared = if (self.exec.q8_backend) |q8| q8.clearWeights() else {};
        const gpu_cleared = if (self.exec.gpu_backend) |vk| vk.clearWeights() else {};
        try result;
        cleared catch |err| {
            self.current = "q8_npu_clear_weights";
            return err;
        };
        gpu_cleared catch |err| {
            self.current = "gpu_clear_weights";
            return err;
        };
    }

    fn report(self: *Bench, name: []const u8, times: []u64, comptime model: ?ModelStage, metrics: anytype) !void {
        const samples = times[self.warmup..];
        std.mem.sort(u64, samples, {}, std.sort.asc(u64));
        const lo = samples[(samples.len - 1) / 2];
        const hi = samples[samples.len / 2];
        const median = lo + (hi - lo) / 2;
        if (median == 0) return error.InsufficientClockResolution;
        const rss = rssBytes(self.io);
        if (self.json) |json| {
            try json.write(.{
                .name = name,
                .status = "measured",
                .model = model,
                .median_ns = median,
                .metrics = metrics,
                .rss_bytes = rss,
            });
        } else {
            var buffer: [512]u8 = undefined;
            var out = std.Io.Writer.fixed(&buffer);
            try out.print("bench={s} ns={d} statistic=median", .{ name, median });
            if (model == .lfm3_text) {
                try out.print(" tokens={d} ffn_dtype={s}", .{ metrics.tokens, self.models.lfm3_text.?.dtype.? });
            }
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
    var tok = try b.load(tokenizer.Tokenizer, .tokenizer, path);
    defer tok.deinit();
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

fn greedyToken(logits: []const f32) !u32 {
    var best: usize = 0;
    for (logits, 0..) |value, i| {
        if (!std.math.isFinite(value)) return error.NonFinite;
        if (value > logits[best]) best = i;
    }
    return @intCast(best);
}

fn benchText(b: *Bench, model: *text.Model) !void {
    try b.prepackHmx(model, b.long_prefill);
    const capacity = @max(base_tokens.len + b.decode_tokens, b.long_prefill + b.long_decode);
    var session = try text.Session.init(allocator, model, capacity);
    defer session.deinit();
    session.exec = b.exec;
    const logits = try allocator.alloc(f32, model.config.vocab_size);
    defer allocator.free(logits);
    const decode_times = try allocator.alloc(u64, b.times.len);
    defer allocator.free(decode_times);
    for (b.times, decode_times) |*prefill_ns, *decode_ns| {
        session.reset();
        const prefill_start = b.start("lfm3_text_prefill");
        try session.prefill(&base_tokens, logits);
        prefill_ns.* = try b.elapsed(prefill_start);
        // Validate and select the greedy continuation outside both timings.
        const best = try greedyToken(logits);
        const decode_start = b.start("lfm3_text_decode");
        try session.forwardToken(best, base_tokens.len, logits);
        decode_ns.* = try b.elapsed(decode_start);
        try checkFinite(logits);
    }
    try b.report("lfm3_text_prefill", b.times, .lfm3_text, .{ .tokens = base_tokens.len });
    try b.report("lfm3_text_decode", decode_times, .lfm3_text, .{ .tokens = 1, .context_tokens = base_tokens.len });

    const tokens = try allocator.alloc(u32, capacity);
    defer allocator.free(tokens);
    tokens[0] = base_tokens[0];
    for (tokens[1..], 0..) |*token, i| token.* = prompt_ids[i % prompt_ids.len];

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
                const next_token = if (greedy) try greedyToken(logits) else tokens[position];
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
        b.long_prefill_top_token = try greedyToken(logits);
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

fn benchAudio(b: *Bench, model: *const audio.Model, features: mel.Features) !void {
    var session = try audio.Session.init(allocator, model, features.frames);
    defer session.deinit();
    session.exec = b.exec;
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

fn benchAudioDuration(b: *Bench, model: *const audio.Model, tables: *const mel.Tables, seconds: u8, keep_output: bool) !?[]f32 {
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

    var session = try audio.Session.init(allocator, model, duration_features.frames);
    defer session.deinit();
    session.exec = b.exec;
    const audio_name = try b.formatStage("lfm3_audio_{d}s", .{seconds});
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

fn benchAudioSweep(b: *Bench, model: *const audio.Model, tables: *const mel.Tables, features: mel.Features, keep_outputs: bool, outputs: *[7]?[]f32) !void {
    try benchAudio(b, model, features);
    for (b.audio_seconds[0..b.audio_count], 0..) |seconds, index| {
        outputs[index] = try benchAudioDuration(b, model, tables, seconds, keep_outputs);
    }
}

// Combined prefill reads the projected rows cached by the audio-duration
// sweep, so the text model is loaded only after those timings and the audio
// model has been released.
fn benchCombinedAudio(b: *Bench, model: *text.Model, outputs: *const [7]?[]f32) !void {
    var max_positions: usize = 0;
    for (b.audio_seconds[0..b.audio_count]) |seconds| {
        max_positions = @max(max_positions, audioShape(seconds).positions);
    }
    const capacity = audio_prefix.len + max_positions + audio_suffix.len;
    try b.prepackHmx(model, capacity);
    var session = try text.Session.init(allocator, model, capacity);
    defer session.deinit();
    session.exec = b.exec;
    const logits = try allocator.alloc(f32, model.config.vocab_size);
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

fn benchDepth(b: *Bench, model: *const depth.Model) !void {
    var session = try depth.Session.init(allocator, model);
    defer session.deinit();
    session.exec = b.exec;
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

fn benchCodec(b: *Bench, model: *const codec.Model) !void {
    var session = try codec.Session.init(allocator, model);
    defer session.deinit();
    session.exec = b.exec;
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

fn benchSpeech(b: *Bench, depth_model: *const depth.Model, codec_model: *const codec.Model) !void {
    for (b.audio_seconds[0..b.audio_count]) |seconds| {
        try benchSpeechDuration(b, depth_model, codec_model, seconds);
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
fn benchSpeechDuration(b: *Bench, depth_model: *const depth.Model, codec_model: *const codec.Model, seconds: u8) !void {
    const frame_count = speechFrameCount(seconds);
    const sample_count = frame_count * codec.samples_per_frame;
    const pcm = try allocator.alloc(f32, sample_count);
    defer allocator.free(pcm);
    const stage_name = try b.formatStage("lfm3_speech_output_{d}s", .{seconds});
    var depth_session = try depth.Session.init(allocator, depth_model);
    defer depth_session.deinit();
    depth_session.exec = b.exec;
    var codec_session = try codec.Session.init(allocator, codec_model);
    defer codec_session.deinit();
    codec_session.exec = b.exec;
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
            for (omni.graph.depth.maskgit_schedule) |count| {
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
        .maskgit_passes = omni.graph.depth.maskgit_schedule.len,
        .depth_dtype = @tagName(depth_model.out_embd.dtype),
        .codec_dtype = @tagName(codec_model.input.weight.dtype),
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

fn benchNativeProduct(b: *Bench, comptime n: usize) !void {
    const name = if (n == 1) "q8_0_native_matvec" else "q8_0_native_matmul";
    const shape: engine.kernels.Shape = .{ .m = 256, .k = 2048, .n = n };
    b.current = name;
    const stride = try engine.quant.Layout(.Q8_0).rowBytes(shape.k);
    const weights = try allocator.alloc(u8, shape.m * stride);
    defer allocator.free(weights);
    for (weights, 0..) |*byte, i| byte.* = switch (i % engine.quant.Layout(.Q8_0).block_bytes) {
        0 => 0,
        1 => 0x28, // little-endian binary16 scale 1/32
        else => @truncate(i),
    };
    try b.finishWeights(measureNativeProduct(b, name, weights, shape, n));
}

fn measureNativeProduct(b: *Bench, name: []const u8, weights: []const u8, shape: engine.kernels.Shape, comptime n: usize) !void {
    const backend = b.exec.q8_backend orelse return error.Unavailable;
    var input: [2048 * n]f32 = undefined;
    fillInput(&input);
    const bytes = try hexagon.nativeInputBytes(shape.k, n);
    var native_input: [2048 / 32 * 8 * hexagon.native_block_bytes]u8 align(4) = undefined;
    try hexagon.packNativeInput(&input, n, native_input[0..bytes]);
    var output: [256 * n]f32 = undefined;
    for (b.times) |*ns| {
        const begin = b.start(name);
        try backend.matmulNativeCancelable(weights, native_input[0..bytes], &output, shape, null);
        ns.* = try b.elapsed(begin);
        try checkFinite(&output);
    }
    try b.report(name, b.times, null, shape);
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
