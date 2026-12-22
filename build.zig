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

// Gate steps execute already-compiled test artifacts through run_gate.py so
// zero tests, per-test failures, unexpected skips and timeouts are machine
// checked and retained as JSON evidence. Artifact arguments also make each
// test compilation an explicit dependency of the gate command.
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
        "--output", output,
        "--summary-output", summary,
        "--manifest", paths.manifest,
        "--schema", paths.schema,
        "--source-root", paths.root,
        "--config", paths.config,
        "--fixture", paths.fixture,
        "--initial-red", paths.initial_red,
        "--toolchain-version", toolchain_version,
        "--toolchain-revision", toolchain_revision,
        "--mode", mode,
        "--target", target_triple,
        "--seed", b.fmt("{d}", .{dnsd_seed}),
        "--timeout-seconds", "300",
    });
    for (binaries) |binary| {
        run.addArgs(&.{ "--bin", binary.name });
        run.addArtifactArg2(binary.artifact, .{ .make_absolute = true });
    }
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
    b.installArtifact(exe);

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
    test_step.dependOn(&b.addRunArtifact(ai_unit_tests).step);

    const ai_test_module = b.createModule(.{
        .root_source_file = b.path("tests/ai_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    ai_test_module.addImport("home", home_mod);
    ai_test_module.addImport("ai", ai_mod);
    const ai_tests = b.addTest(.{ .name = "ai_tests", .root_module = ai_test_module });
    test_step.dependOn(&b.addRunArtifact(ai_tests).step);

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
    test_step.dependOn(&b.addRunArtifact(runtime_tests).step);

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

    const run_step = b.step("run", "Run homed");
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
}
