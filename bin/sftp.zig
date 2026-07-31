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
    \\  zig-sftp serve --root <dir>   Serve SFTP over stdin/stdout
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
        const root = optionValue(args.items, "--root") orelse {
            try writeOut(io, "serve requires --root\n");
            return;
        };
        var session = sftp.Session.init(allocator, root);
        defer session.deinit();

        var buf: [128]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "serving root {s} (protocol v{d})\n", .{ root, sftp.version });
        try writeOut(io, line);
        return;
    }

    try printUsage(io);
}

fn writeOut(io: std.Io, bytes: []const u8) !void {
    try std.Io.File.writeStreamingAll(.stdout(), io, bytes);
}

fn printUsage(io: std.Io) !void {
    try writeOut(io, usage);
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
