const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const registry_gen = @import("src/home/registry_gen.zig");

const dnsd_seed: u64 = 0x5eedd05;

const DnsdImport = struct {
    name: []const u8,
    module: *std.Build.Module,
};

const DnsdTest = struct {
    name: []const u8,
    artifact: *std.Build.Step.Compile,
};

const DnsdPaths = struct {
    root: []const u8,
    reports: []const u8,
    manifest: []const u8,
    schema: []const u8,
    config: []const u8,
    fixture: []const u8,
    initial_red: []const u8,
    runbook: []const u8,
    gate_tool: []const u8,
    release_tool: []const u8,
};

fn dnsdPath(b: *std.Build, parts: []const []const u8) []const u8 {
    return std.fs.path.join(b.allocator, parts) catch @panic("out of memory");
}

fn createDnsdModule(
    b: *std.Build,
    root_source_file: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    imports: []const DnsdImport,
) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path(root_source_file),
        .target = target,
        .optimize = optimize,
    });
    for (imports) |import| module.addImport(import.name, import.module);
    return module;
}

fn createDnsdNghttp2(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) *std.Build.Module {
    const dep = b.dependency("nghttp2", .{});
    const includes = dep.path("lib/includes");
    const lib = b.addLibrary(.{
        .name = "nghttp2",
        .linkage = .static,
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    lib.root_module.addIncludePath(includes);
    // Build only the objects in lib/Makefile.am. The release ships nghttp2ver.h;
    // select the Linux target's POSIX features without running host probes.
    lib.root_module.addCSourceFiles(.{
        .root = dep.path("lib"),
        .files = &.{
            "nghttp2_pq.c",
            "nghttp2_map.c",
            "nghttp2_queue.c",
            "nghttp2_frame.c",
            "nghttp2_buf.c",
            "nghttp2_stream.c",
            "nghttp2_outbound_item.c",
            "nghttp2_session.c",
            "nghttp2_submit.c",
            "nghttp2_helper.c",
            "nghttp2_alpn.c",
            "nghttp2_hd.c",
            "nghttp2_hd_huffman.c",
            "nghttp2_hd_huffman_data.c",
            "nghttp2_version.c",
            "nghttp2_priority_spec.c",
            "nghttp2_option.c",
            "nghttp2_callbacks.c",
            "nghttp2_mem.c",
            "nghttp2_http.c",
            "nghttp2_rcbuf.c",
            "nghttp2_extpri.c",
            "nghttp2_ratelim.c",
            "nghttp2_time.c",
            "nghttp2_debug.c",
            "sfparse.c",
        },
        .flags = &.{
            "-std=c11",
            "-D_POSIX_C_SOURCE=200809L",
            "-DBUILDING_NGHTTP2",
            "-DNGHTTP2_STATICLIB",
            "-DHAVE_ARPA_INET_H",
            "-DHAVE_NETINET_IN_H",
            "-DHAVE_CLOCK_GETTIME",
            "-DHAVE_DECL_CLOCK_MONOTONIC=1",
        },
    });

    const translated = b.addTranslateC(.{
        .root_source_file = dep.path("lib/includes/nghttp2/nghttp2.h"),
        .target = target,
        .optimize = optimize,
    });
    translated.addIncludePath(includes);
    translated.defineCMacro("NGHTTP2_STATICLIB", "1");
    const module = translated.createModule();
    module.linkLibrary(lib);
    return module;
}

fn configureDnsdBlocklist(b: *std.Build, root: *std.Build.Module) !void {
    const path = b.option([]const u8, "dnsd-blocklist", "Embed a local blocklistc snapshot and its <snapshot>.json metadata in dnsd") orelse {
        const options = b.addOptions();
        options.addOption(bool, "has_blocklist", false);
        root.addOptions("dnsd_options", options);
        return;
    };

    const metadata_path = b.fmt("{s}.json", .{path});
    b.dependOnFileContents(b.graph.cwdRelativePath(metadata_path));
    const json = try Io.Dir.cwd().readFileAlloc(b.graph.io, metadata_path, b.allocator, .limited(256 * 1024));
    try embedDnsdSnapshot(b, root, b.graph.cwdRelativePath(path), json);
}

fn embedDnsdSnapshot(b: *std.Build, root: *std.Build.Module, snapshot: std.Build.LazyPath, json: []const u8) !void {
    const options = b.addOptions();
    options.addOption(bool, "has_blocklist", true);
    const meta = try std.json.parseFromSliceLeaky(struct {
        name: []const u8,
        version: []const u8,
        provenance: []const u8,
        license: []const u8,
        source_sha256: []const u8,
        snapshot_digest: []const u8,
    }, b.allocator, json, .{ .ignore_unknown_fields = true, .duplicate_field_behavior = .@"error" });
    inline for (.{ "name", "version", "provenance", "license" }) |field| {
        const text = @field(meta, field);
        if (text.len > 128 or std.mem.trim(u8, text, " ").len == 0) return error.InvalidBlocklistMetadata;
        for (text) |c| if (c < 0x20 or c == 0x7f) return error.InvalidBlocklistMetadata;
        options.addOption([]const u8, field, text);
    }
    inline for (.{ "source_sha256", "snapshot_digest" }) |field| {
        const hex = @field(meta, field);
        var digest: [32]u8 = undefined;
        if (hex.len != 64) return error.InvalidBlocklistDigest;
        _ = try std.fmt.hexToBytes(&digest, hex);
        if (std.mem.allEqual(u8, &digest, 0)) return error.InvalidBlocklistDigest;
        options.addOption([32]u8, field, digest);
    }
    root.addOptions("dnsd_options", options);
    root.addAnonymousImport("dnsd_snapshot", .{ .root_source_file = snapshot });
}

fn createDnsdTest(
    b: *std.Build,
    name: []const u8,
    root_source_file: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    imports: []const DnsdImport,
) *std.Build.Step.Compile {
    return b.addTest(.{
        .name = name,
        .root_module = createDnsdModule(b, root_source_file, target, optimize, imports),
    });
}

fn addDnsdGateInputs(b: *std.Build, run: *std.Build.Step.Run) void {
    const root = b.root.toString(b.allocator) catch @panic("out of memory");
    const dnsd_abs = std.fs.path.join(b.allocator, &.{ root, "dnsd" }) catch @panic("out of memory");
    addDnsdGateInputsRecursive(b, run, dnsd_abs, "dnsd");
    run.addFileInput(b.path("dnsd/reports/initial-red.json"));
}

fn addDnsdGateInputsRecursive(
    b: *std.Build,
    run: *std.Build.Step.Run,
    absolute_dir: []const u8,
    relative_dir: []const u8,
) void {
    b.dependOnDirectoryContents(b.path(relative_dir));
    var dir = Io.Dir.openDirAbsolute(b.graph.io, absolute_dir, .{ .iterate = true }) catch return;
    defer dir.close(b.graph.io);
    var iterator = dir.iterate();
    while (iterator.next(b.graph.io) catch return) |child| {
        if (std.mem.eql(u8, child.name, "reports") or
            std.mem.eql(u8, child.name, ".zig-cache") or
            std.mem.eql(u8, child.name, "zig-out") or
            std.mem.eql(u8, child.name, "__pycache__"))
        {
            continue;
        }
        const stat = dir.statFile(b.graph.io, child.name, .{ .follow_symlinks = false }) catch continue;
        const child_abs = std.fs.path.join(b.allocator, &.{ absolute_dir, child.name }) catch @panic("out of memory");
        const child_rel = std.fs.path.join(b.allocator, &.{ relative_dir, child.name }) catch @panic("out of memory");
        switch (stat.kind) {
            .directory => addDnsdGateInputsRecursive(b, run, child_abs, child_rel),
            .file => run.addFileInput(b.path(child_rel)),
            else => {},
        }
    }
}

// Gate steps execute already-compiled test artifacts through run_gate.py so
// zero tests, per-test failures, unexpected skips and timeouts are machine
// checked and retained as JSON evidence. Artifact arguments also make each
// test compilation an explicit dependency of the gate command; source inputs
// refresh reports when any digest-covered dnsd file changes.
fn addDnsdGateRun(
    b: *std.Build,
    paths: DnsdPaths,
    gate_id: ?[]const u8,
    evidence_kind: ?[]const u8,
    report_basename: []const u8,
    mode: []const u8,
    target_triple: []const u8,
    toolchain_version: []const u8,
    toolchain_revision: []const u8,
    binaries: []const DnsdTest,
) *std.Build.Step.Run {
    const output = dnsdPath(b, &.{ paths.reports, report_basename });
    const summary = b.fmt("{s}.summary.txt", .{output});
    const run = b.addSystemCommand(&.{"python3"});
    run.setName(b.fmt("dnsd {s}", .{gate_id orelse evidence_kind orelse "evidence"}));
    run.addArg(paths.gate_tool);
    if (gate_id) |id| run.addArgs(&.{ "--gate", id });
    if (evidence_kind) |kind| run.addArgs(&.{ "--evidence-kind", kind });
    run.addArgs(&.{
        "--output",             output,
        "--summary-output",     summary,
        "--manifest",           paths.manifest,
        "--schema",             paths.schema,
        "--source-root",        paths.root,
        "--config",             paths.config,
        "--fixture",            paths.fixture,
        "--initial-red",        paths.initial_red,
        "--toolchain-version",  toolchain_version,
        "--toolchain-revision", toolchain_revision,
        "--mode",               mode,
        "--target",             target_triple,
        "--seed",               b.fmt("{d}", .{dnsd_seed}),
        "--timeout-seconds",    "300",
    });
    for (binaries) |binary| {
        run.addArgs(&.{ "--bin", binary.name });
        run.addArtifactArg2(binary.artifact, .{ .make_absolute = true });
    }
    addDnsdGateInputs(b, run);
    run.expectExitCode(0);
    return run;
}

const IntegrationModule = struct {
    id: []const u8,
    source_path: []const u8,
    module: *std.Build.Module,
};

const RegistryBuild = struct {
    listing: registry_gen.Listing,
    modules: []const IntegrationModule,
    root_source_file: std.Build.LazyPath,
    module: *std.Build.Module,
};

fn failRegistryDiagnostic(allocator: std.mem.Allocator, diagnostic: registry_gen.Diagnostic) noreturn {
    const message = diagnostic.format(allocator) catch "integration registry scan failed";
    std.log.err("{s}", .{message});
    @panic("invalid integration registry");
}

fn scanRoots(
    b: *std.Build,
    integrations_dirs: []const []const u8,
) registry_gen.Listing {
    const root = b.root.toString(b.allocator) catch @panic("out of memory");
    const abs_dirs = b.allocator.alloc([]const u8, integrations_dirs.len) catch @panic("out of memory");
    for (integrations_dirs, 0..) |rel_dir, index| {
        abs_dirs[index] = std.fs.path.join(b.allocator, &.{ root, rel_dir }) catch @panic("out of memory");
    }

    const outcome = registry_gen.scanRoots(
        b.allocator,
        b.graph.io,
        root,
        abs_dirs,
    ) catch |err| {
        std.log.err("integration registry scan failed: {t}", .{err});
        @panic("integration registry scan failed");
    };
    return switch (outcome) {
        .ok => |listing| listing,
        .failed => |diagnostic| failRegistryDiagnostic(b.allocator, diagnostic),
    };
}

fn createIntegrationModules(
    b: *std.Build,
    home_mod: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    relative_roots: []const []const u8,
    listing: registry_gen.Listing,
) []const IntegrationModule {
    const modules = b.allocator.alloc(IntegrationModule, listing.entries.len) catch @panic("out of memory");
    const root = b.root.toString(b.allocator) catch @panic("out of memory");
    for (listing.entries, 0..) |entry, index| {
        // The registry generator rejects duplicate ids, so every entry exists in
        // exactly one scanned root; find the first root that provides it.
        var source_path: ?[]const u8 = null;
        for (relative_roots) |relative_root| {
            const candidate = std.fs.path.join(
                b.allocator,
                &.{ relative_root, entry.id, "root.zig" },
            ) catch @panic("out of memory");
            const absolute_candidate = std.fs.path.join(b.allocator, &.{ root, candidate }) catch @panic("out of memory");
            const stat = Io.Dir.cwd().statFile(b.graph.io, absolute_candidate, .{}) catch null;
            if (stat != null and stat.?.kind == .file) {
                source_path = candidate;
                break;
            }
            b.allocator.free(candidate);
        }
        const module = b.createModule(.{
            .root_source_file = b.path(source_path orelse @panic("integration root.zig is missing")),
            .target = target,
            .optimize = optimize,
        });
        module.addImport("home", home_mod);
        modules[index] = .{
            .id = entry.id,
            .source_path = source_path orelse @panic("integration root.zig is missing"),
            .module = module,
        };
    }
    return modules;
}

// Every compiled integration gets its own test artifact so that the test
// blocks in `src/integrations/<id>/*.zig` (not just manifest validation)
// execute under `zig build test`. The test module is compiled from the same
// root entry point with the same `home` import, mirroring the release module.
fn addIntegrationTestSteps(
    b: *std.Build,
    test_step: *std.Build.Step,
    home_mod: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    scope_name: []const u8,
    modules: []const IntegrationModule,
) void {
    for (modules) |integration| {
        const test_module = b.createModule(.{
            .root_source_file = b.path(integration.source_path),
            .target = target,
            .optimize = optimize,
        });
        test_module.addImport("home", home_mod);
        const test_name = std.fmt.allocPrint(
            b.allocator,
            "{s}_{s}_tests",
            .{ scope_name, integration.id },
        ) catch @panic("out of memory");
        const integration_tests = b.addTest(.{
            .name = test_name,
            .root_module = test_module,
        });
        test_step.dependOn(&b.addRunArtifact(integration_tests).step);
    }
}

fn createRegistryBuild(
    b: *std.Build,
    home_mod: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    write_files: *std.Build.Step.WriteFile,
    name: []const u8,
    relative_roots: []const []const u8,
) RegistryBuild {
    const listing = scanRoots(b, relative_roots);
    const modules = createIntegrationModules(b, home_mod, target, optimize, relative_roots, listing);

    const source = registry_gen.renderRegistry(b.allocator, listing) catch @panic("out of memory");
    const root_source_file = write_files.add(name, source);

    const module = b.createModule(.{
        .root_source_file = root_source_file,
        .target = target,
        .optimize = optimize,
    });
    module.addImport("home", home_mod);
    for (modules) |integration| {
        module.addImport(integrationModuleName(integration.id), integration.module);
    }

    return .{
        .listing = listing,
        .modules = modules,
        .root_source_file = root_source_file,
        .module = module,
    };
}

fn integrationModuleName(id: []const u8) []const u8 {
    // Integration names are constrained by the registry generator. The process-wide
    // allocation is retained only for the lifetime of the build script process.
    return std.fmt.allocPrint(std.heap.page_allocator, "integration_{s}", .{id}) catch @panic("out of memory");
}

fn addDirectoryDependencies(b: *std.Build, relative_root: []const u8) void {
    const root = b.root.toString(b.allocator) catch @panic("out of memory");
    const absolute_root = std.fs.path.join(b.allocator, &.{ root, relative_root }) catch @panic("out of memory");
    var dir = Io.Dir.openDirAbsolute(b.graph.io, absolute_root, .{ .iterate = true }) catch return;
    defer dir.close(b.graph.io);
    var iterator = dir.iterate();
    while (iterator.next(b.graph.io) catch return) |child| {
        const stat = dir.statFile(b.graph.io, child.name, .{ .follow_symlinks = false }) catch continue;
        if (stat.kind != .directory) continue;
        const child_path = std.fs.path.join(b.allocator, &.{ relative_root, child.name }) catch @panic("out of memory");
        b.dependOnDirectoryContents(b.path(child_path));
    }
}

fn addInvalidRegistryBuild(
    b: *std.Build,
    home_mod: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    write_files: *std.Build.Step.WriteFile,
    case_name: []const u8,
    expected_error: []const u8,
    test_step: *std.Build.Step,
) void {
    const relative_root = std.fs.path.join(
        b.allocator,
        &.{ "tests", "fixtures", "invalid", case_name },
    ) catch @panic("out of memory");
    const registry = createRegistryBuild(
        b,
        home_mod,
        target,
        optimize,
        write_files,
        std.fmt.allocPrint(b.allocator, "invalid_{s}.zig", .{case_name}) catch @panic("out of memory"),
        &.{std.fs.path.join(b.allocator, &.{ relative_root, "integrations" }) catch @panic("out of memory")},
    );
    const probe = b.addObject(.{
        .name = std.fmt.allocPrint(b.allocator, "check_invalid_{s}", .{case_name}) catch @panic("out of memory"),
        .root_module = registry.module,
    });
    probe.expect_errors = .{ .contains = expected_error };
    test_step.dependOn(&probe.step);
}

fn createZztokModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    kernels: enum { portable, tiered },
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
    if (kernels == .portable) return module;

    const Tier = struct {
        name: []const u8,
        features: std.Target.Cpu.Feature.Set = .empty,
    };
    const tiers: []const Tier = switch (target.result.cpu.arch) {
        .x86_64 => &.{
            .{ .name = "sse2" },
            .{ .name = "avx2", .features = std.Target.x86.featureSet(&.{.avx2}) },
            .{ .name = "avx512", .features = std.Target.x86.featureSet(&.{ .avx512f, .avx512bw, .avx512vl, .avx512dq }) },
        },
        .aarch64 => &.{
            .{ .name = "scalar" },
            .{ .name = "neon", .features = std.Target.aarch64.featureSet(&.{.neon}) },
            .{ .name = "sve", .features = std.Target.aarch64.featureSet(&.{.sve}) },
            .{ .name = "sve2", .features = std.Target.aarch64.featureSet(&.{ .sve, .sve2 }) },
        },
        else => &.{.{ .name = "scalar" }},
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

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const include_fixtures = b.option(
        bool,
        "fixtures",
        "Include test fixtures in the homed registry. `zig build test` always compiles the fixture registry.",
    ) orelse false;

    // Directory membership participates in build invalidation. Adding or removing an
    // integration directory reruns this build script without editing build.zig or a registry file.
    b.dependOnDirectoryContents(b.path("src/integrations"));
    b.dependOnDirectoryContents(b.path("tests/fixtures/integrations"));
    b.dependOnDirectoryContents(b.path("tests/fixtures/invalid"));
    addDirectoryDependencies(b, "src/integrations");
    addDirectoryDependencies(b, "tests/fixtures/integrations");
    addDirectoryDependencies(b, "tests/fixtures/invalid");

    const home_mod = b.addModule("home", .{
        .root_source_file = b.path("src/home/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const archive_mod = b.addModule("archive", .{
        .root_source_file = b.path("src/archive/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    archive_mod.addImport("home", home_mod);
    const ai_mod = b.addModule("ai", .{
        .root_source_file = b.path("src/ai/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    ai_mod.addImport("home", home_mod);
    const engine_mod = b.addModule("engine", .{
        .root_source_file = b.path("src/engine/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    engine_mod.addImport("zztok", createZztokModule(b, target, optimize, .tiered));
    engine_mod.addImport("home", home_mod);
    // LLVM/LLD preserve zztok's weak Linux pthread references without linking libc.
    const engine_llvm: ?bool = if (target.result.os.tag == .linux) true else null;

    // Speech uses zztok's Unicode tables, scanner and ranked BPE without
    // Omni's optional ISA objects, device loaders or daemon dependencies.
    const speech_mod = b.addModule("speech", .{
        .root_source_file = b.path("src/engine/speech.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    speech_mod.addImport("zztok", createZztokModule(b, target, optimize, .portable));
    const speech_install = b.step("install-speech", "Install the standalone NeuTTS and openWakeWord tools");
    const speech_test_step = b.step("test-speech", "Run speech synthesis, wake detection and audio format tests");
    const speech_tests = b.addTest(.{
        .name = "speech_tests",
        .root_module = speech_mod,
        .use_llvm = engine_llvm,
        .use_lld = engine_llvm,
    });
    speech_test_step.dependOn(&b.addRunArtifact(speech_tests).step);
    for ([_]struct { name: []const u8, path: []const u8 }{
        .{ .name = "neutts", .path = "src/engine/speech_main.zig" },
        .{ .name = "openwakeword", .path = "src/engine/wake_main.zig" },
    }) |tool| {
        const root = b.createModule(.{
            .root_source_file = b.path(tool.path),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
        });
        root.addImport("speech", speech_mod);
        const bin = b.addExecutable(.{
            .name = tool.name,
            .root_module = root,
            .use_llvm = engine_llvm,
            .use_lld = engine_llvm,
        });
        speech_install.dependOn(&b.addInstallArtifact(bin, .{}).step);
        const cli_tests = b.addTest(.{
            .name = b.fmt("{s}_cli_tests", .{tool.name}),
            .root_module = root,
            .use_llvm = engine_llvm,
            .use_lld = engine_llvm,
        });
        speech_test_step.dependOn(&b.addRunArtifact(cli_tests).step);
    }

    const speech_models_mod = b.createModule(.{
        .root_source_file = b.path("src/engine/speech_models_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    speech_models_mod.addImport("speech", speech_mod);
    const speech_models_run = b.addRunArtifact(b.addExecutable(.{
        .name = "speech-models-test",
        .root_module = speech_models_mod,
        .use_llvm = engine_llvm,
        .use_lld = engine_llvm,
    }));
    // Keep tampered copies away from user files. Reread external artifacts on every run.
    _ = speech_models_run.addOutputDirectoryArg("speech-denials");
    speech_models_run.addPassthruArgs();
    speech_models_run.stdio = .inherit;
    b.step("test-speech-models", "Check local speech models (-- WEIGHTS_DIR AMELIA_MTV OWW_DIR ALEXA_WAV)").dependOn(&speech_models_run.step);

    // The local worker can import the engine. The control process imports
    // only ai, so it never needs FastRPC, the tokenizer, or model access.
    const omni_mod = b.addModule("omni", .{
        .root_source_file = b.path("src/ai/omni.zig"),
        .target = target,
        .optimize = optimize,
    });
    omni_mod.addImport("ai", ai_mod);
    omni_mod.addImport("engine", engine_mod);
    const discovery_mod = b.addModule("discovery", .{
        .root_source_file = b.path("src/discovery/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    discovery_mod.addImport("home", home_mod);
    const ble_host_mod = b.addModule("ble_host", .{
        .root_source_file = b.path("src/discovery/ble_host.zig"),
        .target = target,
        .optimize = optimize,
    });
    ble_host_mod.addImport("home", home_mod);
    ble_host_mod.addImport("discovery", discovery_mod);
    const ble_fixtures_mod = b.createModule(.{
        .root_source_file = b.path("src/discovery/ble_fixtures.zig"),
        .target = target,
        .optimize = optimize,
    });
    ble_fixtures_mod.addImport("home", home_mod);
    ble_fixtures_mod.addImport("ble_host", ble_host_mod);
    const ble_codec_mod = b.createModule(.{
        .root_source_file = b.path("src/discovery/ble_codec.zig"),
        .target = target,
        .optimize = optimize,
    });
    ble_codec_mod.addImport("home", home_mod);
    const ble_dbus_mod = b.createModule(.{
        .root_source_file = b.path("src/discovery/ble_dbus.zig"),
        .target = target,
        .optimize = optimize,
    });
    ble_dbus_mod.addImport("home", home_mod);
    const registry_gen_mod = b.createModule(.{
        .root_source_file = b.path("src/home/registry_gen.zig"),
        .target = target,
        .optimize = optimize,
    });

    const write_files = b.addWriteFiles();
    const release_registry = createRegistryBuild(
        b,
        home_mod,
        target,
        optimize,
        write_files,
        "release_registry.zig",
        &.{"src/integrations"},
    );
    const fixture_registry = createRegistryBuild(
        b,
        home_mod,
        target,
        optimize,
        write_files,
        "fixture_registry.zig",
        &.{"tests/fixtures/integrations"},
    );
    // Dedicated empty registry keeps the zero-integration compile and adapter
    // denial behavior covered without weakening the release registry checks.
    const empty_registry = createRegistryBuild(
        b,
        home_mod,
        target,
        optimize,
        write_files,
        "empty_registry.zig",
        &.{},
    );

    const homed_registry = if (include_fixtures) createRegistryBuild(
        b,
        home_mod,
        target,
        optimize,
        write_files,
        "fixture_enabled_registry.zig",
        &.{ "src/integrations", "tests/fixtures/integrations" },
    ) else release_registry;

    // Shared single-instance modules. The vendored SQLite C source belongs to
    // the storage module and is linked into every artifact that imports it.
    const core_mod = b.createModule(.{
        .root_source_file = b.path("src/core/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    core_mod.addImport("home", home_mod);

    const rules_mod = b.createModule(.{
        .root_source_file = b.path("src/core/rules.zig"),
        .target = target,
        .optimize = optimize,
    });
    rules_mod.addImport("home", home_mod);
    rules_mod.addImport("core", core_mod);

    const ipc_mod = b.createModule(.{
        .root_source_file = b.path("src/core/ipc.zig"),
        .target = target,
        .optimize = optimize,
    });
    ipc_mod.addImport("home", home_mod);
    ipc_mod.addImport("rules", rules_mod);

    const replication_mod = b.createModule(.{
        .root_source_file = b.path("src/core/replication.zig"),
        .target = target,
        .optimize = optimize,
    });
    replication_mod.addImport("home", home_mod);
    replication_mod.addImport("core", core_mod);

    const storage_mod = b.createModule(.{
        .root_source_file = b.path("src/storage/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    storage_mod.addImport("home", home_mod);
    // Vendored SQLite amalgamation (3.55.0, public domain, see vendor/sqlite/LICENSE.md).
    storage_mod.addIncludePath(b.path("vendor/sqlite"));
    storage_mod.addCSourceFile(.{
        .file = b.path("vendor/sqlite/sqlite3.c"),
        .flags = &.{"-std=c11"},
    });
    storage_mod.link_libc = true;

    const runtime_module = b.createModule(.{
        .root_source_file = b.path("src/core/runtime.zig"),
        .target = target,
        .optimize = optimize,
    });
    runtime_module.addImport("home", home_mod);
    runtime_module.addImport("core", core_mod);
    runtime_module.addImport("rules", rules_mod);
    runtime_module.addImport("storage", storage_mod);
    runtime_module.addImport("ipc", ipc_mod);
    runtime_module.addImport("replication", replication_mod);
    runtime_module.addImport("discovery", discovery_mod);
    runtime_module.addImport("ble_host", ble_host_mod);
    runtime_module.addImport("ble_fixtures", ble_fixtures_mod);
    runtime_module.addImport("registry", homed_registry.module);
    runtime_module.addImport("archive", archive_mod);
    runtime_module.addImport("ai", ai_mod);

    const exe_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    exe_module.addImport("home", home_mod);
    exe_module.addImport("registry", homed_registry.module);
    exe_module.addImport("core", core_mod);
    exe_module.addImport("storage", storage_mod);
    exe_module.addImport("ipc", ipc_mod);
    exe_module.addImport("runtime", runtime_module);
    exe_module.addImport("archive", archive_mod);
    exe_module.addImport("ai", ai_mod);
    const exe = b.addExecutable(.{
        .name = "homed",
        .root_module = exe_module,
    });

    const voice_sim_mod = b.createModule(.{
        .root_source_file = b.path("src/voice_sim/sim.zig"),
        .target = target,
        .optimize = optimize,
    });
    voice_sim_mod.addImport("home", home_mod);
    voice_sim_mod.addImport("ai", ai_mod);
    const voice_sim_main = b.createModule(.{
        .root_source_file = b.path("src/voice_sim/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    voice_sim_main.addImport("voice_sim", voice_sim_mod);
    const voice_sim_exe = b.addExecutable(.{ .name = "voice-sim", .root_module = voice_sim_main });
    const voice_sim_run = b.addRunArtifact(voice_sim_exe);
    voice_sim_run.addPassthruArgs();
    voice_sim_run.stdio = .inherit;
    const voice_sim_step = b.step("voice-sim", "Replay the G2 synthetic home kit (-- --kit-dir DIR --out PATH)");
    voice_sim_step.dependOn(&voice_sim_run.step);

    const engine_bench_exe = b.addExecutable(.{
        .name = "engine-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/engine/cpu_bench.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const engine_bench_run = b.addRunArtifact(engine_bench_exe);
    engine_bench_run.stdio = .inherit;
    const engine_bench_step = b.step("bench-engine", "Run engine CPU microbenchmarks");
    engine_bench_step.dependOn(&engine_bench_run.step);

    // Linux FastRPC is resolved at runtime only on explicit Hexagon placement.
    const omni_dynamic_libc = target.result.os.tag == .linux;
    const omni_bench_mod = b.createModule(.{
        .root_source_file = b.path("src/engine/omni_bench.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = if (omni_dynamic_libc) true else null,
    });
    omni_bench_mod.addImport("engine", engine_mod);
    omni_bench_mod.addImport("omni", omni_mod);
    const omni_bench_exe = b.addExecutable(.{
        .name = "omni-bench",
        .root_module = omni_bench_mod,
        .linkage = if (omni_dynamic_libc) .dynamic else null,
        .use_llvm = engine_llvm,
        .use_lld = engine_llvm,
    });
    const omni_infer_mod = b.createModule(.{
        .root_source_file = b.path("src/ai/omni_main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = if (omni_dynamic_libc) true else null,
    });
    omni_infer_mod.addImport("omni", omni_mod);
    omni_infer_mod.addImport("ai", ai_mod);
    omni_infer_mod.addImport("engine", engine_mod);
    omni_infer_mod.addAnonymousImport("g0_manifest", .{ .root_source_file = b.path("config/ai/g0-manifest.json") });
    const omni_infer_exe = b.addExecutable(.{
        .name = "omni-infer",
        .root_module = omni_infer_mod,
        .linkage = if (omni_dynamic_libc) .dynamic else null,
        .use_llvm = engine_llvm,
        .use_lld = engine_llvm,
    });
    const omni_build = b.step("build-omni", "Compile the local Omni inference worker and benchmark");
    omni_build.dependOn(&omni_infer_exe.step);
    omni_build.dependOn(&omni_bench_exe.step);
    const omni_infer_run = b.addRunArtifact(omni_infer_exe);
    omni_infer_run.addPassthruArgs();
    omni_infer_run.stdio = .inherit;
    b.step("infer-omni", "Complete one local stdin request with LFM3-Omni (CPU or --hexagon)").dependOn(&omni_infer_run.step);
    const omni_bench_run = b.addRunArtifact(omni_bench_exe);
    omni_bench_run.addPassthruArgs();
    omni_bench_run.stdio = .inherit;
    const omni_bench_step = b.step("bench-omni", "Run LFM3-Omni CPU, GPU or --hexagon benchmarks (env: HOME_LFM3_BACKBONE, HOME_LFM3_MMPROJ, HOME_LFM3_TOKENIZER)");
    omni_bench_step.dependOn(&omni_bench_run.step);

    const omni_pack_exe = b.addExecutable(.{
        .name = "omni-pack",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/engine/omni_pack.zig"),
            .target = target,
            .optimize = optimize,
        }),
        .use_llvm = engine_llvm,
        .use_lld = engine_llvm,
    });
    const omni_pack_run = b.addRunArtifact(omni_pack_exe);
    omni_pack_run.addPassthruArgs();
    omni_pack_run.stdio = .inherit;
    b.step("pack-omni", "Prepack optional native weights (-- input.gguf output.hmx)").dependOn(&omni_pack_run.step);

    const omni_install = b.step("install-omni", "Install homed, the local Omni worker, benchmark and offline packer");
    for ([_]*std.Build.Step.Compile{ exe, omni_infer_exe }) |bin| {
        const install = b.addInstallArtifact(bin, .{});
        b.getInstallStep().dependOn(&install.step);
        omni_install.dependOn(&install.step);
    }
    for ([_]*std.Build.Step.Compile{ omni_bench_exe, omni_pack_exe }) |tool|
        omni_install.dependOn(&b.addInstallArtifact(tool, .{}).step);

    // Cross-build the DSP separately from the Linux target and only on
    // demand. Always use the selected external Hexagon LLVM toolchain.
    const dsp_build = b.addSystemCommand(&.{"sh"});
    dsp_build.addFileArg(b.path("tools/ai/build_hexagon_omni.sh"));
    dsp_build.setEnvironmentVariable("ZIG", b.graph.zig_exe);
    dsp_build.has_side_effects = true;
    const dsp_out = dsp_build.addOutputDirectoryArg("hexagon-omni");
    if (b.option(bool, "hexagon", "Include the V75 DSP image in install-omni") orelse false) {
        const skel = "libhome_omni_skel.so";
        omni_install.dependOn(&b.addInstallLibFile(dsp_out.path(b, skel), skel).step);
    }
    const dsp_tests = b.addSystemCommand(&.{"sh"});
    dsp_tests.addFileArg(b.path("tools/ai/test_hexagon_omni.sh"));
    dsp_tests.addDirectoryArg(dsp_out);
    dsp_tests.has_side_effects = true;
    b.step("test-hexagon", "Build V75 operators and run their host numerical fixtures").dependOn(&dsp_tests.step);

    // dnsd shares one module instance per source file across executables and
    // tests. In particular, named `types` imports in different test roots must
    // not become independent copies with incompatible nominal types.
    const home_io = createDnsdModule(b, "src/home/io.zig", target, optimize, &.{});
    const dnsd_types = createDnsdModule(b, "dnsd/src/types.zig", target, optimize, &.{});
    const dnsd_wire = createDnsdModule(b, "dnsd/src/wire.zig", target, optimize, &.{});
    const dnsd_routes = createDnsdModule(b, "dnsd/src/routes.zig", target, optimize, &.{});
    const dnsd_cache = createDnsdModule(b, "dnsd/src/cache.zig", target, optimize, &.{});
    const dnsd_blocklist = createDnsdModule(b, "dnsd/src/blocklist.zig", target, optimize, &.{});
    const dnsd_policy = createDnsdModule(b, "dnsd/src/policy.zig", target, optimize, &.{
        .{ .name = "types", .module = dnsd_types },
    });
    const dnsd_stats = createDnsdModule(b, "dnsd/src/stats.zig", target, optimize, &.{
        .{ .name = "types", .module = dnsd_types },
    });
    const dnsd_tls = b.dependency("tls", .{
        .target = target,
        .optimize = optimize,
    }).module("tls");
    const dnsd_nghttp2 = createDnsdNghttp2(b, target, optimize);
    const dnsd_upstream = createDnsdModule(b, "dnsd/src/upstream.zig", target, optimize, &.{
        .{ .name = "types", .module = dnsd_types },
        .{ .name = "wire", .module = dnsd_wire },
        .{ .name = "tls", .module = dnsd_tls },
        .{ .name = "nghttp2", .module = dnsd_nghttp2 },
        .{ .name = "home_io", .module = home_io },
    });
    const dnsd_config = createDnsdModule(b, "dnsd/src/config.zig", target, optimize, &.{
        .{ .name = "upstream", .module = dnsd_upstream },
        .{ .name = "routes", .module = dnsd_routes },
        .{ .name = "blocklist", .module = dnsd_blocklist },
        .{ .name = "policy", .module = dnsd_policy },
        .{ .name = "cache", .module = dnsd_cache },
        .{ .name = "stats", .module = dnsd_stats },
        .{ .name = "types", .module = dnsd_types },
    });
    const dnsd_server = createDnsdModule(b, "dnsd/src/server.zig", target, optimize, &.{
        .{ .name = "upstream", .module = dnsd_upstream },
        .{ .name = "types", .module = dnsd_types },
        .{ .name = "wire", .module = dnsd_wire },
        .{ .name = "routes", .module = dnsd_routes },
        .{ .name = "policy", .module = dnsd_policy },
        .{ .name = "cache", .module = dnsd_cache },
        .{ .name = "blocklist", .module = dnsd_blocklist },
        .{ .name = "stats", .module = dnsd_stats },
    });
    const dnsd_control = createDnsdModule(b, "dnsd/src/control.zig", target, optimize, &.{
        .{ .name = "config", .module = dnsd_config },
        .{ .name = "types", .module = dnsd_types },
        .{ .name = "policy", .module = dnsd_policy },
        .{ .name = "stats", .module = dnsd_stats },
        .{ .name = "cache", .module = dnsd_cache },
        .{ .name = "blocklist", .module = dnsd_blocklist },
    });
    const dnsd_home_bridge = createDnsdModule(b, "dnsd/src/home_bridge.zig", target, optimize, &.{
        .{ .name = "types", .module = dnsd_types },
        .{ .name = "stats", .module = dnsd_stats },
    });
    const dnsd_voice_contract = createDnsdModule(b, "dnsd/src/voice_contract.zig", target, optimize, &.{
        .{ .name = "types", .module = dnsd_types },
        .{ .name = "stats", .module = dnsd_stats },
        .{ .name = "home_bridge", .module = dnsd_home_bridge },
    });

    const dnsd_main_imports = [_]DnsdImport{
        .{ .name = "home_io", .module = home_io },
        .{ .name = "server", .module = dnsd_server },
        .{ .name = "upstream", .module = dnsd_upstream },
        .{ .name = "routes", .module = dnsd_routes },
        .{ .name = "policy", .module = dnsd_policy },
        .{ .name = "blocklist", .module = dnsd_blocklist },
        .{ .name = "types", .module = dnsd_types },
        .{ .name = "wire", .module = dnsd_wire },
    };
    const dnsd_exe = b.addExecutable(.{
        .name = "dnsd",
        .root_module = createDnsdModule(b, "dnsd/src/main.zig", target, optimize, &dnsd_main_imports),
    });
    configureDnsdBlocklist(b, dnsd_exe.root_module) catch |err| {
        const failure = b.addFail(b.fmt("Invalid -Ddnsd-blocklist metadata (<snapshot>.json): {s}", .{@errorName(err)}));
        dnsd_exe.step.dependOn(&failure.step);
    };
    const dnsd_step = b.step("dnsd", "Install just the DNS daemon");
    dnsd_step.dependOn(&b.addInstallArtifact(dnsd_exe, .{}).step);
    b.getInstallStep().dependOn(dnsd_step);

    const blocklistc_exe = b.addExecutable(.{
        .name = "blocklistc",
        .root_module = createDnsdModule(b, "dnsd/tools/blocklistc.zig", target, optimize, &.{
            .{ .name = "blocklist", .module = dnsd_blocklist },
        }),
    });
    const blocklistc_step = b.step("blocklistc", "Install the offline DNS blocklist compiler");
    blocklistc_step.dependOn(&b.addInstallArtifact(blocklistc_exe, .{}).step);
    b.getInstallStep().dependOn(blocklistc_step);

    const dnsd_bench_exe = b.addExecutable(.{
        .name = "dnsd-bench",
        .root_module = createDnsdModule(b, "dnsd/tools/bench.zig", target, optimize, &.{
            .{ .name = "wire", .module = dnsd_wire },
            .{ .name = "routes", .module = dnsd_routes },
            .{ .name = "cache", .module = dnsd_cache },
            .{ .name = "policy", .module = dnsd_policy },
            .{ .name = "blocklist", .module = dnsd_blocklist },
        }),
    });

    const repo_root = b.root.toString(b.allocator) catch @panic("out of memory");
    const dnsd_root = dnsdPath(b, &.{ repo_root, "dnsd" });
    const dnsd_paths = DnsdPaths{
        .root = dnsd_root,
        .reports = dnsdPath(b, &.{ dnsd_root, "reports" }),
        .manifest = dnsdPath(b, &.{ dnsd_root, "tests/suite_manifest.json" }),
        .schema = dnsdPath(b, &.{ dnsd_root, "tests/baseline.schema.json" }),
        .config = dnsdPath(b, &.{ dnsd_root, "tests/fixtures/gate_config.json" }),
        .fixture = dnsdPath(b, &.{ dnsd_root, "tests/fixtures/sample_blocklist.txt" }),
        .initial_red = dnsdPath(b, &.{ dnsd_root, "reports/initial-red.json" }),
        .runbook = dnsdPath(b, &.{ dnsd_root, "docs/runbook.md" }),
        .gate_tool = dnsdPath(b, &.{ dnsd_root, "tools/run_gate.py" }),
        .release_tool = dnsdPath(b, &.{ dnsd_root, "tools/release_report.py" }),
    };
    const zig_version = if (@hasDecl(builtin, "zig_version_string")) builtin.zig_version_string else "unknown";
    const zig_revision = if (@hasDecl(builtin, "zig_commit_hash")) builtin.zig_commit_hash else zig_version;
    const dnsd_target_triple = target.query.zigTriple(b.allocator) catch @panic("out of memory");

    const dnsd_wire_test_module = createDnsdModule(b, "dnsd/tests/wire_test.zig", target, optimize, &.{
        .{ .name = "wire", .module = dnsd_wire },
        .{ .name = "types", .module = dnsd_types },
    });
    const dnsd_test_wire = DnsdTest{
        .name = "wire",
        .artifact = b.addTest(.{ .name = "dnsd_wire_tests", .root_module = dnsd_wire_test_module }),
    };
    const dnsd_test_fuzz_smoke = DnsdTest{
        .name = "fuzz_smoke",
        .artifact = b.addTest(.{
            .name = "dnsd_fuzz_smoke_tests",
            .root_module = dnsd_wire_test_module,
            .filters = &.{"W02"},
        }),
    };
    const dnsd_test_routes = DnsdTest{
        .name = "routes",
        .artifact = createDnsdTest(b, "dnsd_routes_tests", "dnsd/tests/routes_test.zig", target, optimize, &.{
            .{ .name = "routes", .module = dnsd_routes },
        }),
    };
    const dnsd_test_cache = DnsdTest{
        .name = "cache",
        .artifact = createDnsdTest(b, "dnsd_cache_tests", "dnsd/tests/cache_test.zig", target, optimize, &.{
            .{ .name = "cache", .module = dnsd_cache },
        }),
    };
    const dnsd_test_policy = DnsdTest{
        .name = "policy",
        .artifact = createDnsdTest(b, "dnsd_policy_tests", "dnsd/tests/policy_test.zig", target, optimize, &.{
            .{ .name = "policy", .module = dnsd_policy },
        }),
    };
    const dnsd_test_blocklist = DnsdTest{
        .name = "blocklist",
        .artifact = createDnsdTest(b, "dnsd_blocklist_tests", "dnsd/tests/blocklist_test.zig", target, optimize, &.{
            .{ .name = "blocklist", .module = dnsd_blocklist },
        }),
    };
    const blocklist_tests = b.step("test-blocklist", "Test the DNS snapshot compiler, lookup and offline provisioning");
    blocklist_tests.dependOn(&b.addRunArtifact(dnsd_test_blocklist.artifact).step);
    const provider_tests = b.addSystemCommand(&.{ "python3", "-B" });
    provider_tests.addFileArg(b.path("dnsd/tests/blocklist_provider_test.py"));
    provider_tests.addArg("--blocklistc");
    provider_tests.addArtifactArg2(blocklistc_exe, .{ .make_absolute = true });
    provider_tests.addFileInput(b.path("dnsd/tools/blocklist_provider.py"));
    provider_tests.addFileInput(b.path("dnsd/blocklists/providers.json"));
    blocklist_tests.dependOn(&provider_tests.step);

    // Exercise the real metadata parser and daemon root. A well-formed sidecar
    // for a different list must fail compilation, not merely fail at startup.
    const blocklist_fixture = b.addRunArtifact(blocklistc_exe);
    blocklist_fixture.addArgs(&.{ "compile", "--input" });
    blocklist_fixture.addFileArg(b.path("dnsd/tests/fixtures/sample_blocklist.txt"));
    blocklist_fixture.addArg("--output");
    const fixture_snapshot = blocklist_fixture.addOutputFileArg("sample.bin");
    const stale_sidecar =
        \\{"name":"sample","version":"stale","provenance":"synthetic","license":"CC0-1.0",
        \\ "source_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        \\ "snapshot_digest":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}
    ;
    const embed_probe = b.addExecutable(.{
        .name = "dnsd-stale-blocklist",
        .root_module = createDnsdModule(b, "dnsd/src/main.zig", target, optimize, &dnsd_main_imports),
    });
    embedDnsdSnapshot(b, embed_probe.root_module, fixture_snapshot, stale_sidecar) catch @panic("invalid test metadata");
    embed_probe.expect_errors = .{ .contains = "embedded blocklist snapshot digest does not match metadata" };
    blocklist_tests.dependOn(&embed_probe.step);

    const dnsd_test_stats = DnsdTest{
        .name = "stats",
        .artifact = createDnsdTest(b, "dnsd_stats_tests", "dnsd/tests/stats_test.zig", target, optimize, &.{
            .{ .name = "stats", .module = dnsd_stats },
        }),
    };
    const dnsd_test_harness = DnsdTest{
        .name = "harness",
        .artifact = createDnsdTest(b, "dnsd_harness_tests", "dnsd/tests/harness.zig", target, optimize, &.{
            .{ .name = "types", .module = dnsd_types },
        }),
    };
    const dnsd_test_control = DnsdTest{
        .name = "control",
        .artifact = createDnsdTest(b, "dnsd_control_tests", "dnsd/tests/control_test.zig", target, optimize, &.{
            .{ .name = "config", .module = dnsd_config },
            .{ .name = "control", .module = dnsd_control },
            .{ .name = "routes", .module = dnsd_routes },
            .{ .name = "types", .module = dnsd_types },
            .{ .name = "policy", .module = dnsd_policy },
            .{ .name = "stats", .module = dnsd_stats },
            .{ .name = "cache", .module = dnsd_cache },
            .{ .name = "blocklist", .module = dnsd_blocklist },
        }),
    };
    const dnsd_test_upstream_artifact = createDnsdTest(b, "dnsd_upstream_tests", "dnsd/tests/upstream_test.zig", target, optimize, &.{
        .{ .name = "upstream", .module = dnsd_upstream },
        .{ .name = "wire", .module = dnsd_wire },
        .{ .name = "types", .module = dnsd_types },
        .{ .name = "tls", .module = dnsd_tls },
        .{ .name = "nghttp2", .module = dnsd_nghttp2 },
    });
    const dnsd_test_upstream = DnsdTest{
        .name = "upstream",
        .artifact = dnsd_test_upstream_artifact,
    };
    const dnsd_test_home = DnsdTest{
        .name = "home",
        .artifact = createDnsdTest(b, "dnsd_home_tests", "dnsd/tests/home_test.zig", target, optimize, &.{
            .{ .name = "voice_contract", .module = dnsd_voice_contract },
        }),
    };
    const dnsd_test_integration = DnsdTest{
        .name = "integration",
        .artifact = createDnsdTest(b, "dnsd_integration_tests", "dnsd/tests/integration_test.zig", target, optimize, &.{
            .{ .name = "types", .module = dnsd_types },
            .{ .name = "routes", .module = dnsd_routes },
            .{ .name = "policy", .module = dnsd_policy },
            .{ .name = "cache", .module = dnsd_cache },
            .{ .name = "blocklist", .module = dnsd_blocklist },
            .{ .name = "stats", .module = dnsd_stats },
            .{ .name = "server", .module = dnsd_server },
        }),
    };
    const dnsd_test_receiver = DnsdTest{
        .name = "receiver",
        .artifact = b.addTest(.{ .name = "dnsd_receiver_tests", .root_module = dnsd_exe.root_module }),
    };

    const dnsd_g1_binaries = [_]DnsdTest{
        dnsd_test_wire,
        dnsd_test_routes,
        dnsd_test_cache,
        dnsd_test_policy,
        dnsd_test_blocklist,
        dnsd_test_stats,
        dnsd_test_harness,
        dnsd_test_control,
        dnsd_test_upstream,
        dnsd_test_home,
    };
    const dnsd_g0_binaries = [_]DnsdTest{dnsd_test_harness};
    const dnsd_g2_binaries = [_]DnsdTest{ dnsd_test_integration, dnsd_test_upstream, dnsd_test_wire, dnsd_test_routes, dnsd_test_receiver };
    const dnsd_g3_binaries = [_]DnsdTest{ dnsd_test_control, dnsd_test_upstream, dnsd_test_wire, dnsd_test_receiver };
    const dnsd_g4_binaries = [_]DnsdTest{ dnsd_test_policy, dnsd_test_stats, dnsd_test_upstream, dnsd_test_integration, dnsd_test_routes, dnsd_test_receiver };
    const dnsd_g5_binaries = [_]DnsdTest{ dnsd_test_home, dnsd_test_routes, dnsd_test_integration };
    const dnsd_fuzz_binaries = [_]DnsdTest{dnsd_test_fuzz_smoke};

    const build_options = b.addOptions();
    build_options.addOption([]const u8, "repo_root", b.root.toString(b.allocator) catch @panic("out of memory"));
    build_options.addOption([]const u8, "invalid_fixtures_root", "tests/fixtures/invalid");

    const test_module = b.createModule(.{
        .root_source_file = b.path("tests/harness.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_module.addImport("home", home_mod);
    test_module.addImport("registry", release_registry.module);
    test_module.addImport("fixture_registry", fixture_registry.module);
    test_module.addImport("registry_gen", registry_gen_mod);
    test_module.addOptions("build_options", build_options);
    for (fixture_registry.modules) |integration| {
        test_module.addImport(integrationModuleName(integration.id), integration.module);
    }
    for (release_registry.modules) |integration| {
        test_module.addImport(integrationModuleName(integration.id), integration.module);
    }

    const tests = b.addTest(.{ .root_module = test_module });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run unit and contract validation tests");
    test_step.dependOn(&run_tests.step);

    const home_tests = b.addTest(.{ .name = "home_tests", .root_module = home_mod });
    test_step.dependOn(&b.addRunArtifact(home_tests).step);

    const home_io_tests = b.addTest(.{ .name = "home_io_tests", .root_module = home_io });
    test_step.dependOn(&b.addRunArtifact(home_io_tests).step);
    test_step.dependOn(&b.addRunArtifact(dnsd_test_receiver.artifact).step);

    // Execute the tests embedded in every compiled driver module (release and
    // fixture registries) rather than only compiling them transitively.
    addIntegrationTestSteps(b, test_step, home_mod, target, optimize, "release", release_registry.modules);
    addIntegrationTestSteps(b, test_step, home_mod, target, optimize, "fixture", fixture_registry.modules);

    const discovery_unit_tests = b.addTest(.{ .name = "discovery_unit_tests", .root_module = discovery_mod });
    test_step.dependOn(&b.addRunArtifact(discovery_unit_tests).step);

    const discovery_test_module = b.createModule(.{
        .root_source_file = b.path("tests/discovery_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    discovery_test_module.addImport("home", home_mod);
    discovery_test_module.addImport("discovery", discovery_mod);
    discovery_test_module.addImport("fixture_registry", fixture_registry.module);
    const discovery_tests = b.addTest(.{ .name = "discovery_tests", .root_module = discovery_test_module });
    test_step.dependOn(&b.addRunArtifact(discovery_tests).step);

    const ble_host_test_module = b.createModule(.{
        .root_source_file = b.path("tests/ble_host_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    ble_host_test_module.addImport("home", home_mod);
    ble_host_test_module.addImport("ble_host", ble_host_mod);
    ble_host_test_module.addImport("ble_fixtures", ble_fixtures_mod);
    const ble_host_tests = b.addTest(.{ .name = "ble_host_tests", .root_module = ble_host_test_module });
    test_step.dependOn(&b.addRunArtifact(ble_host_tests).step);

    const ble_fixtures_tests = b.addTest(.{ .name = "ble_fixtures_tests", .root_module = ble_fixtures_mod });
    test_step.dependOn(&b.addRunArtifact(ble_fixtures_tests).step);

    const ble_codec_tests = b.addTest(.{ .name = "ble_codec_tests", .root_module = ble_codec_mod });
    test_step.dependOn(&b.addRunArtifact(ble_codec_tests).step);

    const ble_dbus_tests = b.addTest(.{ .name = "ble_dbus_tests", .root_module = ble_dbus_mod });
    test_step.dependOn(&b.addRunArtifact(ble_dbus_tests).step);

    const core_tests = b.addTest(.{ .name = "core_tests", .root_module = core_mod });
    test_step.dependOn(&b.addRunArtifact(core_tests).step);

    const rules_unit_tests = b.addTest(.{ .name = "rules_unit_tests", .root_module = rules_mod });
    test_step.dependOn(&b.addRunArtifact(rules_unit_tests).step);

    const rules_test_module = b.createModule(.{
        .root_source_file = b.path("tests/rules_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    rules_test_module.addImport("home", home_mod);
    rules_test_module.addImport("core", core_mod);
    rules_test_module.addImport("rules", rules_mod);
    const rules_tests = b.addTest(.{ .name = "rules_tests", .root_module = rules_test_module });
    test_step.dependOn(&b.addRunArtifact(rules_tests).step);

    const ipc_tests = b.addTest(.{ .name = "ipc_tests", .root_module = ipc_mod });
    test_step.dependOn(&b.addRunArtifact(ipc_tests).step);

    const replication_test_module = b.createModule(.{
        .root_source_file = b.path("tests/replication_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    replication_test_module.addImport("home", home_mod);
    replication_test_module.addImport("replication", replication_mod);
    const replication_tests = b.addTest(.{ .name = "replication_tests", .root_module = replication_test_module });
    test_step.dependOn(&b.addRunArtifact(replication_tests).step);

    const storage_tests = b.addTest(.{ .name = "storage_tests", .root_module = storage_mod });
    test_step.dependOn(&b.addRunArtifact(storage_tests).step);

    const archive_unit_tests = b.addTest(.{ .name = "archive_unit_tests", .root_module = archive_mod });
    test_step.dependOn(&b.addRunArtifact(archive_unit_tests).step);

    const archive_test_module = b.createModule(.{
        .root_source_file = b.path("tests/archive_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    archive_test_module.addImport("home", home_mod);
    archive_test_module.addImport("archive", archive_mod);
    const archive_tests = b.addTest(.{ .name = "archive_tests", .root_module = archive_test_module });
    test_step.dependOn(&b.addRunArtifact(archive_tests).step);

    const ai_unit_tests = b.addTest(.{ .name = "ai_unit_tests", .root_module = ai_mod });
    const ai_test_step = b.step("test-ai", "Run AI adapter, worker and service tests");
    ai_test_step.dependOn(&b.addRunArtifact(ai_unit_tests).step);

    const ai_test_module = b.createModule(.{
        .root_source_file = b.path("tests/ai_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    ai_test_module.addImport("home", home_mod);
    ai_test_module.addImport("ai", ai_mod);
    const ai_tests = b.addTest(.{ .name = "ai_tests", .root_module = ai_test_module });
    ai_test_step.dependOn(&b.addRunArtifact(ai_tests).step);
    const omni_tests = b.addTest(.{
        .name = "omni_tests",
        .root_module = omni_mod,
        .use_llvm = engine_llvm,
        .use_lld = engine_llvm,
    });
    const omni_test_run = b.addRunArtifact(omni_tests);
    omni_test_run.setCwd(b.path("."));
    omni_test_run.addFileInput(b.path("config/ai/g0-manifest.json"));
    ai_test_step.dependOn(&omni_test_run.step);
    test_step.dependOn(ai_test_step);

    const voice_test_module = b.createModule(.{
        .root_source_file = b.path("tests/voice_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    voice_test_module.addImport("home", home_mod);
    voice_test_module.addImport("ai", ai_mod);
    const voice_tests = b.addTest(.{ .name = "voice_tests", .root_module = voice_test_module });
    const voice_test_step = b.step("test-voice", "Run voice authority and G2 simulator tests");
    voice_test_step.dependOn(&b.addRunArtifact(voice_tests).step);

    const g2_kit_test_module = b.createModule(.{
        .root_source_file = b.path("tests/g2_kit_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    g2_kit_test_module.addImport("voice_sim", voice_sim_mod);
    const g2_kit_tests = b.addTest(.{ .name = "g2_kit_tests", .root_module = g2_kit_test_module });
    const g2_kit_run = b.addRunArtifact(g2_kit_tests);
    g2_kit_run.setEnvironmentVariable("HOME_PROJECT_ROOT", repo_root);
    g2_kit_run.addFileInput(b.path("tests/fixtures/omni-kit/home.json"));
    g2_kit_run.addFileInput(b.path("tests/fixtures/omni-kit/cases.fr.jsonl"));
    voice_test_step.dependOn(&g2_kit_run.step);
    test_step.dependOn(voice_test_step);

    const engine_unit_tests = b.addTest(.{
        .name = "engine_unit_tests",
        .root_module = engine_mod,
        .use_llvm = engine_llvm,
        .use_lld = engine_llvm,
    });
    const engine_test_run = b.addRunArtifact(engine_unit_tests);
    engine_test_run.setCwd(b.path("."));
    engine_test_run.addFileInput(b.path("config/ai/g0-manifest.json"));
    engine_test_run.addFileInput(b.path("tests/fixtures/lfm3-tokenizer-cases.json"));
    engine_test_run.addFileInput(b.path("tests/fixtures/lfm3-audio-ref.json"));
    engine_test_run.addFileInput(b.path("tests/fixtures/lfm3-codec-ref.json"));
    engine_test_run.addFileInput(b.path("tests/fixtures/silero-vad-ref.json"));
    for ([_][]const u8{ "HOME_LFM3_TOKENIZER", "HOME_LFM3_BACKBONE", "HOME_LFM3_MMPROJ", "HOME_SILERO_VAD" }) |key| {
        const path = b.graph.environ_map.get(key) orelse continue;
        const source = if (std.fs.path.isAbsolute(path)) b.graph.cwdRelativePath(path) else b.path(path);
        engine_test_run.addFileInput(source);
        if (std.mem.eql(u8, key, "HOME_LFM3_TOKENIZER") or std.mem.eql(u8, key, "HOME_LFM3_BACKBONE"))
            omni_test_run.addFileInput(source);
    }
    const engine_test_step = b.step("test-engine", "Run engine, LFM3 text and audio, and Silero VAD tests");
    engine_test_step.dependOn(&engine_test_run.step);
    test_step.dependOn(engine_test_step);
    test_step.dependOn(speech_test_step);

    const plan_tests = b.addTest(.{
        .name = "h5_plan_tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/engine/plan_test.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const plan_test_step = b.step("h5-plan-tests", "Run portable H5.2C0 plan and scheduler tests");
    plan_test_step.dependOn(&b.addRunArtifact(plan_tests).step);

    // Runtime tests compile a separate runtime module against the fixture
    // registry so driver lifecycle, adapters and transports are exercised.
    const runtime_fixture_module = b.createModule(.{
        .root_source_file = b.path("src/core/runtime.zig"),
        .target = target,
        .optimize = optimize,
    });
    runtime_fixture_module.addImport("home", home_mod);
    runtime_fixture_module.addImport("core", core_mod);
    runtime_fixture_module.addImport("rules", rules_mod);
    runtime_fixture_module.addImport("storage", storage_mod);
    runtime_fixture_module.addImport("ipc", ipc_mod);
    runtime_fixture_module.addImport("replication", replication_mod);
    runtime_fixture_module.addImport("discovery", discovery_mod);
    runtime_fixture_module.addImport("ble_host", ble_host_mod);
    runtime_fixture_module.addImport("ble_fixtures", ble_fixtures_mod);
    runtime_fixture_module.addImport("registry", release_registry.module);
    runtime_fixture_module.addImport("archive", archive_mod);
    runtime_fixture_module.addImport("ai", ai_mod);

    const runtime_test_module = b.createModule(.{
        .root_source_file = b.path("tests/runtime_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    runtime_test_module.addImport("home", home_mod);
    runtime_test_module.addImport("core", core_mod);
    runtime_test_module.addImport("rules", rules_mod);
    runtime_test_module.addImport("ipc", ipc_mod);
    runtime_test_module.addImport("replication", replication_mod);
    runtime_test_module.addImport("storage", storage_mod);
    runtime_test_module.addImport("registry", release_registry.module);
    runtime_test_module.addImport("fixture_registry", fixture_registry.module);
    runtime_test_module.addImport("empty_registry", empty_registry.module);
    runtime_test_module.addImport("discovery", discovery_mod);
    runtime_test_module.addImport("ble_host", ble_host_mod);
    runtime_test_module.addImport("ble_fixtures", ble_fixtures_mod);
    runtime_test_module.addImport("runtime_fixture", runtime_fixture_module);
    runtime_test_module.addImport("archive", archive_mod);
    runtime_test_module.addImport("ai", ai_mod);
    const runtime_tests = b.addTest(.{ .name = "runtime_tests", .root_module = runtime_test_module });
    const runtime_test_step = b.step("test-runtime", "Run runtime integration tests with the fixture registry");
    runtime_test_step.dependOn(&b.addRunArtifact(runtime_tests).step);
    test_step.dependOn(runtime_test_step);

    // Comptime contract tests. Each fixture must fail compilation, and the expected
    // diagnostic must name the offending integration and field.
    addInvalidRegistryBuild(b, home_mod, target, optimize, write_files, "id_mismatch", "[integration 'id_mismatch', field 'id']", test_step);
    addInvalidRegistryBuild(b, home_mod, target, optimize, write_files, "duplicate_capability", "[integration 'duplicate_capability', field 'capabilities']", test_step);
    addInvalidRegistryBuild(b, home_mod, target, optimize, write_files, "missing_execute", "[integration 'missing_execute', field 'execute']", test_step);
    addInvalidRegistryBuild(b, home_mod, target, optimize, write_files, "missing_discover", "[integration 'missing_discover', field 'discover']", test_step);
    addInvalidRegistryBuild(b, home_mod, target, optimize, write_files, "missing_poll", "[integration 'missing_poll', field 'poll']", test_step);
    addInvalidRegistryBuild(b, home_mod, target, optimize, write_files, "invalid_match", "[integration 'invalid_match', field 'matches']", test_step);
    addInvalidRegistryBuild(b, home_mod, target, optimize, write_files, "cloud_local_match", "[integration 'cloud_local_match', field 'matches']", test_step);
    addInvalidRegistryBuild(b, home_mod, target, optimize, write_files, "wrong_signature", "[integration 'wrong_signature', field 'refresh']", test_step);

    const dnsd_mode = switch (optimize) {
        .debug => "Debug",
        .safe => "ReleaseSafe",
        .fast => "ReleaseFast",
        .small => "ReleaseSmall",
    };
    const dnsd_g1_run = addDnsdGateRun(b, dnsd_paths, "G1", null, "g1.json", dnsd_mode, dnsd_target_triple, zig_version, zig_revision, dnsd_g1_binaries[0..]);
    test_step.dependOn(&dnsd_g1_run.step);

    const dnsd_g0_run = addDnsdGateRun(b, dnsd_paths, "G0", null, "g0.json", dnsd_mode, dnsd_target_triple, zig_version, zig_revision, dnsd_g0_binaries[0..]);
    const gate_check_step = b.step("gate-check", "Run dnsd G0 harness, manifest, negative-control and baseline checks");
    gate_check_step.dependOn(&dnsd_g0_run.step);

    const dnsd_g2_run = addDnsdGateRun(b, dnsd_paths, "G2", null, "g2.json", dnsd_mode, dnsd_target_triple, zig_version, zig_revision, dnsd_g2_binaries[0..]);
    const integration_step = b.step("test-integration", "Run dnsd G2 network, upstream and receiver scenarios");
    integration_step.dependOn(&dnsd_g2_run.step);

    const dnsd_g3_run = addDnsdGateRun(b, dnsd_paths, "G3", null, "g3.json", dnsd_mode, dnsd_target_triple, zig_version, zig_revision, dnsd_g3_binaries[0..]);
    const security_step = b.step("test-security", "Run dnsd G3 defensive control, upstream, wire and receiver tests");
    security_step.dependOn(&dnsd_g3_run.step);

    const dnsd_fuzz_run = addDnsdGateRun(b, dnsd_paths, null, "fuzz-smoke", "fuzz-smoke.json", dnsd_mode, dnsd_target_triple, zig_version, zig_revision, dnsd_fuzz_binaries[0..]);
    const fuzz_step = b.step("fuzz-smoke", "Run bounded dnsd wire parser fuzz/security smoke");
    fuzz_step.dependOn(&dnsd_fuzz_run.step);

    const dnsd_g4_run = addDnsdGateRun(b, dnsd_paths, "G4", null, "g4.json", dnsd_mode, dnsd_target_triple, zig_version, zig_revision, dnsd_g4_binaries[0..]);
    const recovery_step = b.step("test-recovery", "Run dnsd G4 recovery, restart and failure-injection scenarios");
    recovery_step.dependOn(&dnsd_g4_run.step);

    const dnsd_g5_run = addDnsdGateRun(b, dnsd_paths, "G5", null, "g5.json", dnsd_mode, dnsd_target_triple, zig_version, zig_revision, dnsd_g5_binaries[0..]);
    const home_step = b.step("test-home", "Run dnsd G5 deterministic home and voice contract scenarios");
    home_step.dependOn(&dnsd_g5_run.step);

    const bench_run = b.addRunArtifact(dnsd_bench_exe);
    bench_run.addArgs(&.{
        b.fmt("--output={s}", .{dnsdPath(b, &.{ dnsd_paths.reports, "g6.json" })}),
        b.fmt("--samples={s}", .{dnsdPath(b, &.{ dnsd_paths.reports, "g6.samples.jsonl" })}),
        b.fmt("--source-root={s}", .{dnsd_paths.root}),
        b.fmt("--config={s}", .{dnsd_paths.config}),
        b.fmt("--fixture={s}", .{dnsd_paths.fixture}),
        b.fmt("--seed={d}", .{dnsd_seed}),
        b.fmt("--toolchain-version={s}", .{zig_version}),
        b.fmt("--toolchain-revision={s}", .{zig_revision}),
    });
    bench_run.addPassthruArgs();
    bench_run.stdio = .inherit;
    const bench_step = b.step("bench", "Run dnsd G6 benchmark; without target hardware the report is BLOCKED");
    bench_step.dependOn(&bench_run.step);

    const release_run = b.addSystemCommand(&.{"python3"});
    release_run.setName("dnsd G7 release evidence");
    release_run.addArg(dnsd_paths.release_tool);
    release_run.addArgs(&.{
        "--reports",       dnsd_paths.reports,
        "--source-root",   dnsd_paths.root,
        "--runbook",       dnsd_paths.runbook,
        "--artifact-root", dnsd_paths.reports,
        "--format",        "both",
        "--json-output",   dnsdPath(b, &.{ dnsd_paths.reports, "release-summary.json" }),
    });
    release_run.expectExitCode(0);
    const release_step = b.step("release-check", "Validate dnsd G0-G7 reports and release evidence without live changes");
    release_step.dependOn(&release_run.step);

    const deploy_test_run = b.addSystemCommand(&.{ "python3", "-B" });
    deploy_test_run.setName("systemd deployment checks");
    deploy_test_run.addFileArg(b.path("tests/deploy_systemd_test.py"));
    deploy_test_run.addArg("--dnsd");
    deploy_test_run.addArtifactArg2(dnsd_exe, .{ .make_absolute = true });
    deploy_test_run.stdio = .inherit;
    const deploy_test_step = b.step("test-deploy", "Verify systemd units, dnsd config examples and notify readiness");
    deploy_test_step.dependOn(&deploy_test_run.step);

    const run_step = b.step("run", "Run homed");
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);
    // Run the installed homed so `agent` can resolve its sibling omni-infer.
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    run_cmd.stdio = .inherit;
}
