//! zig-sftp CLI.
//!
//! A thin shell over the library: everything it does is a library call, so the
//! command surface cannot drift from what the protocol layer actually
//! supports, and the library stays usable without it.

const std = @import("std");
const sftp = @import("sftp");

const usage =
    \\zig-sftp - SFTP protocol tools
    \\
    \\Usage:
    \\  zig-sftp serve --root <dir> [--scan | --scan-db <path> | --no-scan]
    \\                                Serve SFTP over stdin/stdout
    \\  zig-sftp check-path --root <dir> <path>
    \\                                Resolve a client path against a root
    \\  zig-sftp version              Print the protocol version
    \\
    \\`serve` speaks SFTP on stdin/stdout, which is how an SSH daemon invokes a
    \\subsystem. Point sshd at it with:
    \\
    \\  Subsystem sftp /path/to/zig-sftp serve --root /srv/data
    \\
;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(allocator);
    var it = std.process.Args.Iterator.init(init.minimal.args);
    _ = it.skip();
    while (it.next()) |a| try args.append(allocator, a);

    if (args.items.len == 0) {
        try printUsage(io);
        return;
    }

    const command = args.items[0];

    if (std.mem.eql(u8, command, "version")) {
        var buf: [64]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "SFTP protocol version {d}\n", .{sftp.version});
        try writeOut(io, line);
        return;
    }

    if (std.mem.eql(u8, command, "check-path")) {
        const root = optionValue(args.items, "--root") orelse {
            try writeOut(io, "check-path requires --root\n");
            return;
        };
        const requested = positionalAfterOptions(args.items) orelse {
            try writeOut(io, "check-path requires a path\n");
            return;
        };

        // Exposed as a command because path confinement is the part of a file
        // server worth being able to check from the outside.
        const resolved = sftp.resolveWithin(allocator, root, requested) catch |err| {
            var buf: [256]u8 = undefined;
            const line = try std.fmt.bufPrint(&buf, "refused: {s} ({t})\n", .{ requested, err });
            try writeOut(io, line);
            return;
        };
        defer allocator.free(resolved);

        var buf: [4096]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "{s}\n", .{resolved});
        try writeOut(io, line);
        return;
    }

    if (std.mem.eql(u8, command, "serve")) {
        const root_arg = optionValue(args.items, "--root") orelse {
            try writeErr(io, "serve requires --root\n");
            std.process.exit(2);
        };
        const real_root = if (std.fs.path.isAbsolute(root_arg))
            try std.Io.Dir.realPathFileAbsoluteAlloc(io, root_arg, allocator)
        else
            try std.Io.Dir.cwd().realPathFileAlloc(io, root_arg, allocator);
        defer allocator.free(real_root);

        const no_scan = hasFlag(args.items, "--no-scan");
        const want_scan = hasFlag(args.items, "--scan");
        const scan_db = optionValue(args.items, "--scan-db");

        var zav_scanner: ?*sftp.ZavScanner = null;
        defer if (zav_scanner) |zs| zs.deinit();

        const use_scan = !no_scan and (want_scan or scan_db != null or sftp.has_zav);
        var active_scanner: ?sftp.Scanner = null;
        if (use_scan) {
            if (!sftp.has_zav) {
                try writeErr(io, "scan requested, but zig-sftp was built with -Dscan=false\n");
                std.process.exit(2);
            }
            zav_scanner = if (scan_db) |db_path|
                try sftp.ZavScanner.initFromDb(allocator, io, db_path)
            else
                try sftp.ZavScanner.initBuiltin(allocator, io);
            active_scanner = zav_scanner.?.scanner();
        }

        var session = sftp.Session.initWithIo(allocator, io, real_root, active_scanner);
        defer session.deinit();
        try session.serveStream(.stdin(), .stdout());
        return;
    }

    try printUsage(io);
}

fn writeOut(io: std.Io, bytes: []const u8) !void {
    try std.Io.File.writeStreamingAll(.stdout(), io, bytes);
}

fn writeErr(io: std.Io, bytes: []const u8) !void {
    try std.Io.File.writeStreamingAll(.stderr(), io, bytes);
}

fn printUsage(io: std.Io) !void {
    try writeOut(io, usage);
}

fn hasFlag(args: []const []const u8, name: []const u8) bool {
    for (args) |a| {
        if (std.mem.eql(u8, a, name)) return true;
    }
    return false;
}

fn optionValue(args: []const []const u8, name: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], name) and i + 1 < args.len) return args[i + 1];
    }
    return null;
}

/// The first argument that is neither an option nor an option's value.
fn positionalAfterOptions(args: []const []const u8) ?[]const u8 {
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.startsWith(u8, args[i], "--")) {
            i += 1;
            continue;
        }
        return args[i];
    }
    return null;
}
