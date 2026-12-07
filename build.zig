const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const enable_scan = b.option(bool, "scan", "Link zig-anti-virus in-process to scan staged uploads on CLOSE") orelse true;

    const options = b.addOptions();
    options.addOption(bool, "enable_scan", enable_scan);
    const options_mod = options.createModule();

    const sftp_mod = b.addModule("sftp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    sftp_mod.addImport("build_options", options_mod);
    if (enable_scan) {
        if (b.lazyDependency("zig_anti_virus", .{ .target = target, .optimize = optimize })) |zav_dep| {
            sftp_mod.addImport("zav", zav_dep.module("zav"));
        }
    }

    // The CLI is a thin shell over the library, so the protocol stays usable
    // on its own and the command surface cannot drift from it.
    const cli_dep = b.lazyDependency("zig_cli", .{ .target = target, .optimize = optimize });

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("bin/sftp.zig"),
        .target = target,
        .optimize = optimize,
    });
    exe_mod.addImport("sftp", sftp_mod);
    if (cli_dep) |dep| exe_mod.addImport("cli", dep.module("zig_cli"));

    const exe = b.addExecutable(.{ .name = "zig-sftp", .root_module = exe_mod });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    b.step("run", "Run the SFTP CLI").dependOn(&run_cmd.step);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_mod.addImport("build_options", options_mod);
    if (enable_scan) {
        if (b.lazyDependency("zig_anti_virus", .{ .target = target, .optimize = optimize })) |zav_dep| {
            test_mod.addImport("zav", zav_dep.module("zav"));
        }
    }
    const tests = b.addTest(.{ .root_module = test_mod });

    const integration_mod = b.createModule(.{
        .root_source_file = b.path("tests/sftp_integration.zig"),
        .target = target,
        .optimize = optimize,
    });
    integration_mod.addImport("build_options", options_mod);
    const integration_exe = b.addExecutable(.{
        .name = "sftp-integration-test",
        .root_module = integration_mod,
    });
    const run_integration = b.addRunArtifact(integration_exe);
    run_integration.addArtifactArg(exe);

    const test_step = b.step("test", "Run unit, fuzz, and SFTP client integration tests");
    test_step.dependOn(&b.addRunArtifact(tests).step);
    test_step.dependOn(&run_integration.step);

    // `zig build cross` builds a release binary for every distributed target
    // into zig-out/cross/<target>/zig-sftp, which is what the release workflow
    // packages. Linux binaries link statically against musl so one file runs
    // on any distro (Raspberry Pi OS included); macOS always links libSystem
    // dynamically, so no linkage is forced there. The default `zig build` is
    // untouched by this step.
    const cross_step = b.step("cross", "Build release binaries for every distributed target");
    for (cross_targets) |triple| {
        const query = std.Target.Query.parse(.{ .arch_os_abi = triple }) catch unreachable;
        const cross_target = b.resolveTargetQuery(query);
        const cross_optimize: std.builtin.OptimizeMode = .ReleaseFast;

        const cross_sftp = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = cross_target,
            .optimize = cross_optimize,
        });
        cross_sftp.addImport("build_options", options_mod);
        if (enable_scan) {
            if (b.lazyDependency("zig_anti_virus", .{ .target = cross_target, .optimize = cross_optimize })) |zav_dep| {
                cross_sftp.addImport("zav", zav_dep.module("zav"));
            }
        }
        const cross_cli = b.lazyDependency("zig_cli", .{ .target = cross_target, .optimize = cross_optimize });
        const cross_mod = b.createModule(.{
            .root_source_file = b.path("bin/sftp.zig"),
            .target = cross_target,
            .optimize = cross_optimize,
        });
        cross_mod.addImport("sftp", cross_sftp);
        if (cross_cli) |dep| cross_mod.addImport("cli", dep.module("zig_cli"));

        const cross_exe = b.addExecutable(.{
            .name = "zig-sftp",
            .root_module = cross_mod,
            .linkage = if (cross_target.result.os.tag == .linux) .static else null,
        });
        const install = b.addInstallArtifact(cross_exe, .{
            .dest_dir = .{ .override = .{ .custom = b.fmt("cross/{s}", .{triple}) } },
        });
        cross_step.dependOn(&install.step);
    }
}

/// The targets the release workflow publishes. Keep in sync with
/// .github/workflows/release.yml and the README's install section.
const cross_targets = [_][]const u8{
    "aarch64-linux-musl",
    "x86_64-linux-musl",
    "aarch64-macos",
    "x86_64-macos",
};
