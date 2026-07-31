const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sftp_mod = b.addModule("sftp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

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

    const tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.step("test", "Run unit tests").dependOn(&b.addRunArtifact(tests).step);
}
