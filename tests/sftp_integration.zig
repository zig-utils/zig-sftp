//! Integration test exercising the compiled `zig-sftp serve` binary against the
//! real OpenSSH `sftp -D` client.
//!
//! Verifies:
//! 1. Uploading a clean file succeeds and the file appears with exact contents after CLOSE.
//! 2. When built with `-Dscan=true`, uploading an EICAR test file is refused by
//!    zig-anti-virus on CLOSE, and neither the target file nor any staged temp
//!    file exists on disk.

const std = @import("std");
const build_options = @import("build_options");

const eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(allocator);
    var it = std.process.Args.Iterator.init(init.minimal.args);
    _ = it.skip();
    while (it.next()) |a| try args.append(allocator, a);

    if (args.items.len < 1) {
        std.debug.print("usage: sftp-integration-test <path-to-zig-sftp>\n", .{});
        std.process.exit(2);
    }
    const sftp_bin = args.items[0];

    var rand_bytes: [8]u8 = undefined;
    io.random(&rand_bytes);
    const work_dir = try std.fmt.allocPrint(allocator, "/tmp/zig-sftp-it-{x}", .{rand_bytes});
    defer allocator.free(work_dir);

    const root_dir = try std.fs.path.join(allocator, &.{ work_dir, "root" });
    defer allocator.free(root_dir);
    const client_dir = try std.fs.path.join(allocator, &.{ work_dir, "client" });
    defer allocator.free(client_dir);

    try std.Io.Dir.createDirAbsolute(io, work_dir, .default_dir);
    defer cleanupDir(io, work_dir);
    try std.Io.Dir.createDirAbsolute(io, root_dir, .default_dir);
    try std.Io.Dir.createDirAbsolute(io, client_dir, .default_dir);

    const clean_src = try std.fs.path.join(allocator, &.{ client_dir, "clean.txt" });
    defer allocator.free(clean_src);
    const clean_payload = "clean upload payload via zig-sftp\n";
    try writeAbsolute(io, clean_src, clean_payload);

    const eicar_src = try std.fs.path.join(allocator, &.{ client_dir, "eicar.com" });
    defer allocator.free(eicar_src);
    try writeAbsolute(io, eicar_src, eicar);

    const server_cmd = try std.fmt.allocPrint(allocator, "{s} serve --root {s}", .{ sftp_bin, root_dir });
    defer allocator.free(server_cmd);

    // 1. Clean upload via OpenSSH sftp client.
    {
        const batch = try std.fmt.allocPrint(allocator, "put {s} clean.txt\n", .{clean_src});
        defer allocator.free(batch);
        const batch_path = try std.fs.path.join(allocator, &.{ client_dir, "clean.batch" });
        defer allocator.free(batch_path);
        try writeAbsolute(io, batch_path, batch);

        const res = try std.process.run(allocator, io, .{
            .argv = &.{ "sftp", "-b", batch_path, "-D", server_cmd },
        });
        defer allocator.free(res.stdout);
        defer allocator.free(res.stderr);

        if (res.term != .exited or res.term.exited != 0) {
            std.debug.print("clean sftp upload failed: {s}\n", .{res.stderr});
            std.process.exit(1);
        }

        const uploaded = try std.fs.path.join(allocator, &.{ root_dir, "clean.txt" });
        defer allocator.free(uploaded);
        const f = try std.Io.Dir.openFileAbsolute(io, uploaded, .{ .mode = .read_only });
        defer f.close(io);
        var buf: [256]u8 = undefined;
        const n = try f.readPositionalAll(io, &buf, 0);
        if (!std.mem.eql(u8, buf[0..n], clean_payload)) {
            std.debug.print("clean upload content mismatch: got '{s}'\n", .{buf[0..n]});
            std.process.exit(1);
        }
    }

    // 2. EICAR upload when built with -Dscan=true: must be refused and absent.
    if (build_options.enable_scan) {
        const batch = try std.fmt.allocPrint(allocator, "put {s} eicar.com\n", .{eicar_src});
        defer allocator.free(batch);
        const batch_path = try std.fs.path.join(allocator, &.{ client_dir, "eicar.batch" });
        defer allocator.free(batch_path);
        try writeAbsolute(io, batch_path, batch);

        const res = try std.process.run(allocator, io, .{
            .argv = &.{ "sftp", "-b", batch_path, "-D", server_cmd },
        });
        defer allocator.free(res.stdout);
        defer allocator.free(res.stderr);

        if (res.term == .exited and res.term.exited == 0) {
            std.debug.print("EICAR upload unexpectedly succeeded!\nstdout: {s}\nstderr: {s}\n", .{ res.stdout, res.stderr });
            std.process.exit(1);
        }

        const eicar_dst = try std.fs.path.join(allocator, &.{ root_dir, "eicar.com" });
        defer allocator.free(eicar_dst);
        if (std.Io.Dir.accessAbsolute(io, eicar_dst, .{})) |_| {
            std.debug.print("EICAR file exists on disk after rejection!\n", .{});
            std.process.exit(1);
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }

        // Verify no leftover staged temp files remain in root_dir.
        var dir = try std.Io.Dir.openDirAbsolute(io, root_dir, .{ .iterate = true });
        defer dir.close(io);
        var dit = dir.iterate();
        while (try dit.next(io)) |ent| {
            if (std.mem.startsWith(u8, ent.name, ".zig-sftp-stage.")) {
                std.debug.print("leftover staged temp file: {s}\n", .{ent.name});
                std.process.exit(1);
            }
        }
    }
}

fn writeAbsolute(io: std.Io, path: []const u8, data: []const u8) !void {
    const f = try std.Io.Dir.createFileAbsolute(io, path, .{ .truncate = true });
    defer f.close(io);
    try f.writeStreamingAll(io, data);
}

fn cleanupDir(io: std.Io, path: []const u8) void {
    var d = std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true }) catch return;
    defer d.close(io);
    var buf: [4096]u8 = undefined;
    var it = d.iterate();
    while (it.next(io) catch null) |ent| {
        const sub = std.fmt.bufPrint(&buf, "{s}/{s}", .{ path, ent.name }) catch continue;
        if (ent.kind == .directory) {
            cleanupDir(io, sub);
        } else {
            d.deleteFile(io, ent.name) catch {};
        }
    }
    std.Io.Dir.deleteDirAbsolute(io, path) catch {};
}
