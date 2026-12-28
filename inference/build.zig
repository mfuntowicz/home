const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const zztok = createZztokModule(b, target, optimize);
    const ring_wait = b.addModule("ring_wait", .{
        .root_source_file = b.path("src/platform/ring_wait.zig"),
        .target = target,
        .optimize = optimize,
    });
    const engine = b.addModule("inference", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    engine.addImport("zztok", zztok);
    engine.addImport("ring_wait", ring_wait);
    const speech = b.addModule("speech", .{
        .root_source_file = b.path("src/speech.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    speech.addImport("zztok", zztok);

    // Module-only consumers don't need the CLI graph or its environment.
    if (!(b.option(bool, "tools", "Expose the inference tools and test steps") orelse b.isRoot())) return;
    // Zig caches the configured graph, including Run's environment. Model
    // paths and the external DSP toolchain can change between invocations.
    b.graph.poisonCache();
    const tools: Tools = .{
        .b = b,
        .target = target,
        .optimize = optimize,
        // LLVM/LLD preserve zztok's weak Linux pthread references without libc.
        .llvm = if (target.result.os.tag == .linux) true else null,
    };
    const tests = b.step("test", "Run inference, speech and command-line tests");
    tools.addSpeech(speech, tests);
    tools.addEngine(engine, ring_wait, tests);
}

const Tools = struct {
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    llvm: ?bool,

    fn module(t: Tools, source: []const u8, link_libc: ?bool) *std.Build.Module {
        return t.b.createModule(.{
            .root_source_file = t.b.path(source),
            .target = t.target,
            .optimize = t.optimize,
            .link_libc = link_libc,
        });
    }

    fn executable(t: Tools, name: []const u8, root: *std.Build.Module) *std.Build.Step.Compile {
        return t.b.addExecutable(.{
            .name = name,
            .root_module = root,
            .linkage = if (root.link_libc == true) .dynamic else null,
            .use_llvm = t.llvm,
            .use_lld = t.llvm,
        });
    }

    fn install(t: Tools, group: *std.Build.Step, bin: *std.Build.Step.Compile) void {
        const artifact = t.b.addInstallArtifact(bin, .{});
        group.dependOn(&artifact.step);
        t.b.getInstallStep().dependOn(&artifact.step);
    }

    fn runTests(t: Tools, name: []const u8, root: *std.Build.Module) *std.Build.Step.Run {
        return t.b.addRunArtifact(t.b.addTest(.{
            .name = name,
            .root_module = root,
            .use_llvm = t.llvm,
            .use_lld = t.llvm,
        }));
    }

    fn modelTests(t: Tools, name: []const u8, root: *std.Build.Module, keys: []const []const u8) *std.Build.Step.Run {
        const b = t.b;
        const run = t.runTests(name, root);
        // Fixtures belong to this package, even when another build runs us.
        run.setCwd(b.path("."));
        run.setEnvironmentVariable("HOME_PROJECT_ROOT", ".");
        for (keys) |key| {
            const path = b.graph.environ_map.get(key) orelse continue;
            // Preserve model paths relative to the caller, not the fixture directory.
            if (!std.fs.path.isAbsolute(path)) {
                const cwd = std.process.currentPathAlloc(b.graph.io, b.allocator) catch @panic("cannot resolve model path");
                run.setEnvironmentVariable(key, b.pathJoin(&.{ cwd, path }));
            }
            // Model directories may change in place without changing their paths.
            run.has_side_effects = true;
        }
        return run;
    }

    fn addSpeech(t: Tools, speech: *std.Build.Module, tests: *std.Build.Step) void {
        const b = t.b;
        const install_step = b.step("install-speech", "Install the standalone speech tools and audio benchmark");
        const speech_tests = b.step("test-speech", "Run speech synthesis, wake detection, Silero VAD and audio format tests");
        const cli_tests = b.step("test-speech-cli", "Run standalone speech command-line tests");
        tests.dependOn(speech_tests);
        speech_tests.dependOn(cli_tests);
        const run = t.modelTests("speech_tests", speech, &.{ "HOME_OWW_DIR", "HOME_NEUTTS_NANO", "HOME_SILERO_VAD" });
        run.addFileInput(b.path("tests/fixtures/silero-vad-ref.json"));
        speech_tests.dependOn(&run.step);

        for ([_]struct { name: []const u8, path: []const u8 }{
            .{ .name = "neutts", .path = "src/speech_main.zig" },
            .{ .name = "neutts-nano", .path = "src/nano_main.zig" },
            .{ .name = "openwakeword", .path = "src/wake_main.zig" },
            .{ .name = "silero-vad", .path = "src/vad_main.zig" },
        }) |tool| {
            const root = t.module(tool.path, false);
            root.addImport("speech", speech);
            t.install(install_step, t.executable(tool.name, root));
            const cli = t.runTests(b.fmt("{s}_cli_tests", .{tool.name}), root);
            cli.has_side_effects = b.graph.environ_map.get("HOME_SILERO_VAD") != null;
            cli_tests.dependOn(&cli.step);
        }

        const audio = t.executable("audio-bench", t.module("src/audio_bench.zig", false));
        t.install(install_step, audio);
        // Reject surplus arguments before opening either model, without
        // publishing a partial benchmark record to stdout.
        const invalid = b.addRunArtifact(audio);
        invalid.addArgs(&.{ "wake", "vad.gguf", "extra" });
        invalid.expectExitCode(1);
        invalid.expectStdErrMatch("usage: audio-bench");
        invalid.expectStdOutEqual("");
        cli_tests.dependOn(&invalid.step);
        addRunStep(b, "bench-audio", "Benchmark openWakeWord and Silero VAD (-- OWW_DIR SILERO_GGUF)", b.addRunArtifact(audio));

        const models = t.module("src/speech_models_test.zig", false);
        models.addImport("speech", speech);
        const check = b.addRunArtifact(t.executable("speech-models-test", models));
        // Keep tampered copies away from user files.
        _ = check.addOutputDirectoryArg("speech-denials");
        addRunStep(b, "test-speech-models", "Check local speech models (-- WEIGHTS_DIR AMELIA_MTV OWW_DIR ALEXA_WAV)", check);
    }

    fn addEngine(t: Tools, engine: *std.Build.Module, ring_wait: *std.Build.Module, tests: *std.Build.Step) void {
        const b = t.b;
        const engine_tests = b.step("test-engine", "Run engine and LFM3-Omni tests");
        const run = t.modelTests("engine_unit_tests", engine, &.{ "HOME_LFM3_TOKENIZER", "HOME_LFM3_BACKBONE", "HOME_LFM3_MMPROJ" });
        run.addFileInput(b.path("config/ai/g0-manifest.json"));
        run.addFileInput(b.path("tests/fixtures/lfm3-tokenizer-cases.json"));
        run.addFileInput(b.path("tests/fixtures/lfm3-audio-ref.json"));
        run.addFileInput(b.path("tests/fixtures/lfm3-codec-ref.json"));
        engine_tests.dependOn(&run.step);
        tests.dependOn(engine_tests);

        const plan = b.addTest(.{
            .name = "h5_plan_tests",
            .root_module = t.module("src/plan_test.zig", null),
        });
        const plan_tests = b.step("h5-plan-tests", "Run portable H5.2C0 plan and scheduler tests");
        plan_tests.dependOn(&b.addRunArtifact(plan).step);
        tests.dependOn(plan_tests);

        const cpu = t.module("src/cpu_bench.zig", null);
        cpu.addImport("ring_wait", ring_wait);
        const cpu_bench = b.addExecutable(.{ .name = "engine-bench", .root_module = cpu });
        addRunStep(b, "bench-engine", "Run engine CPU microbenchmarks", b.addRunArtifact(cpu_bench));

        // Only the accelerator-capable Linux tools need the dynamic loader.
        const dynamic_libc: ?bool = if (t.target.result.os.tag == .linux) true else null;
        const benchmark = t.module("src/omni_bench.zig", dynamic_libc);
        benchmark.addImport("engine", engine);
        const bench = t.executable("omni-bench", benchmark);
        b.step("build-omni-bench", "Compile the standalone LFM3-Omni benchmark").dependOn(&bench.step);
        addRunStep(b, "bench-omni", "Run LFM3-Omni CPU, GPU or --hexagon benchmarks (env: HOME_LFM3_BACKBONE, HOME_LFM3_MMPROJ, HOME_LFM3_TOKENIZER)", b.addRunArtifact(bench));
        const pack = t.executable("omni-pack", t.module("src/omni_pack.zig", null));
        addRunStep(b, "pack-omni", "Prepack optional native weights (-- input.gguf output.hmx)", b.addRunArtifact(pack));
        const omni = b.step("install-omni", "Install the Omni benchmark and offline packer");
        t.install(omni, bench);
        t.install(omni, pack);
        addHexagonSteps(b, omni);

        const device = t.module("src/omni_device.zig", dynamic_libc);
        device.addImport("ring_wait", ring_wait);
        const probe = t.executable("omni-device", device);
        b.step("install-omni-device", "Install the V75 device check").dependOn(&b.addInstallArtifact(probe, .{}).step);
    }
};

fn addRunStep(b: *std.Build, name: []const u8, description: []const u8, run: *std.Build.Step.Run) void {
    run.addPassthruArgs();
    run.stdio = .inherit;
    b.step(name, description).dependOn(&run.step);
}

fn addHexagonSteps(b: *std.Build, omni: *std.Build.Step) void {
    // The V75 compiler is only invoked by test-hexagon or an explicit install.
    const dsp = b.addSystemCommand(&.{"sh"});
    dsp.addFileArg(b.path("tools/ai/build_hexagon_omni.sh"));
    dsp.setEnvironmentVariable("ZIG", b.graph.zig_exe);
    dsp.has_side_effects = true;
    const out = dsp.addOutputDirectoryArg("hexagon-omni");
    if (b.option(bool, "hexagon", "Include the V75 DSP image in install-omni") orelse false) {
        const skel = "libhome_omni_skel.so";
        const image = b.addInstallLibFile(out.path(b, skel), skel);
        omni.dependOn(&image.step);
        b.getInstallStep().dependOn(&image.step);
    }
    const tests = b.addSystemCommand(&.{"sh"});
    tests.addFileArg(b.path("tools/ai/test_hexagon_omni.sh"));
    tests.addDirectoryArg(out);
    tests.has_side_effects = true;
    b.step("test-hexagon", "Build V75 operators and run their host numerical fixtures").dependOn(&tests.step);
}

fn createZztokModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) *std.Build.Module {
    // Keep host and -Dcpu features out of the dispatcher and every lower tier.
    // Only the separately compiled objects may use their advertised ISA.
    var query = target.query;
    query.cpu_model = .baseline;
    query.cpu_features_add = .empty;
    query.cpu_features_sub = .empty;
    const baseline = b.resolveTargetQuery(query);
    const module = b.createModule(.{
        .root_source_file = b.path("vendor/zztok/src/root.zig"),
        .target = baseline,
        .optimize = optimize,
    });

    const Tier = struct {
        name: []const u8,
        features: std.Target.Cpu.Feature.Set = .empty,
    };
    const scalar: []const Tier = &.{.{ .name = "scalar" }};
    const tiers: []const Tier = switch (target.result.cpu.arch) {
        .x86_64 => &.{
            .{ .name = "sse2" },
            .{ .name = "avx2", .features = std.Target.x86.featureSet(&.{.avx2}) },
            .{ .name = "avx512", .features = std.Target.x86.featureSet(&.{ .avx512f, .avx512bw, .avx512vl, .avx512dq }) },
        },
        .aarch64 => if (target.result.os.tag == .linux) &.{
            .{ .name = "scalar" },
            .{ .name = "neon", .features = std.Target.aarch64.featureSet(&.{.neon}) },
            .{ .name = "sve", .features = std.Target.aarch64.featureSet(&.{.sve}) },
            .{ .name = "sve2", .features = std.Target.aarch64.featureSet(&.{ .sve, .sve2 }) },
        } else scalar,
        else => scalar,
    };
    for (tiers) |tier| {
        query.cpu_features_add = tier.features;
        module.addObject(b.addObject(.{
            .name = b.fmt("zztok_{s}", .{tier.name}),
            .root_module = b.createModule(.{
                .root_source_file = b.path(b.fmt("vendor/zztok/src/simd/tier_{s}.zig", .{tier.name})),
                .target = if (tier.features.isEmpty()) baseline else b.resolveTargetQuery(query),
                .optimize = optimize,
                .pic = true,
            }),
        }));
    }
    return module;
}
