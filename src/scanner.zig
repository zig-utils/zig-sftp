//! Upload scanning interface and optional in-process zig-anti-virus adapter.
//!
//! `Session` depends only on the `Scanner` vtable so tests and library callers
//! can inject any scanner, while builds with `-Dscan=true` link `zig-anti-virus`
//! in-process and expose `ZavScanner`.

const std = @import("std");
const build_options = @import("build_options");

pub const has_zav = build_options.enable_scan;

pub const Verdict = union(enum) {
    clean,
    infected: []const u8,
    err: []const u8,
};

pub const Scanner = struct {
    ptr: *anyopaque,
    scanFileFn: *const fn (
        ptr: *anyopaque,
        io: std.Io,
        file: std.Io.File,
        display_name: []const u8,
        msg_buf: []u8,
    ) Verdict,

    pub fn scanFile(
        self: Scanner,
        io: std.Io,
        file: std.Io.File,
        display_name: []const u8,
        msg_buf: []u8,
    ) Verdict {
        return self.scanFileFn(self.ptr, io, file, display_name, msg_buf);
    }
};

pub const ZavScanner = if (has_zav) struct {
    const zav = @import("zav");
    const Self = @This();

    allocator: std.mem.Allocator,
    io: std.Io,
    engine: zav.engine.scan.Engine,
    pipeline: *zav.engine.scan.Pipeline,
    temp_db_dir: ?[]u8 = null,

    /// Open a compiled `.zavdb` signature database for in-process scanning.
    pub fn initFromDb(allocator: std.mem.Allocator, io: std.Io, db_path: []const u8) !*Self {
        const self = try allocator.create(Self);
        errdefer allocator.destroy(self);

        const dir_path = std.fs.path.dirname(db_path) orelse ".";
        const base = std.fs.path.basename(db_path);
        var dir = if (std.fs.path.isAbsolute(dir_path))
            try std.Io.Dir.openDirAbsolute(io, dir_path, .{})
        else
            try std.Io.Dir.cwd().openDir(io, dir_path, .{});
        defer dir.close(io);

        self.allocator = allocator;
        self.io = io;
        self.temp_db_dir = null;
        self.engine = try zav.engine.scan.Engine.open(allocator, io, dir, base, .{ .allow_unsigned = true });
        errdefer self.engine.close(allocator);

        self.pipeline = try zav.engine.scan.Pipeline.init(allocator, io, &self.engine);
        return self;
    }

    /// Compile the built-in signatures (including EICAR) into a temporary
    /// database and open it for in-process scanning.
    pub fn initBuiltin(allocator: std.mem.Allocator, io: std.Io) !*Self {
        const self = try allocator.create(Self);
        errdefer allocator.destroy(self);

        var rand_bytes: [8]u8 = undefined;
        io.random(&rand_bytes);
        const dir_name = try std.fmt.allocPrint(allocator, "/tmp/zig-sftp-zav-{x}", .{rand_bytes});
        errdefer allocator.free(dir_name);

        try std.Io.Dir.createDirAbsolute(io, dir_name, .default_dir);
        errdefer std.Io.Dir.deleteDirAbsolute(io, dir_name) catch {};

        var dir = try std.Io.Dir.openDirAbsolute(io, dir_name, .{});
        defer dir.close(io);

        {
            var compiler = zav.compile.compiler.Compiler.init(allocator);
            defer compiler.deinit();
            try compiler.addBuiltin();
            _ = try compiler.write(io, dir, "builtin.zavdb", .{ .db_version = 1 });
        }

        self.allocator = allocator;
        self.io = io;
        self.temp_db_dir = dir_name;
        self.engine = try zav.engine.scan.Engine.open(allocator, io, dir, "builtin.zavdb", .{ .allow_unsigned = true });
        errdefer {
            self.engine.close(allocator);
            dir.deleteFile(io, "builtin.zavdb") catch {};
        }

        self.pipeline = try zav.engine.scan.Pipeline.init(allocator, io, &self.engine);
        return self;
    }

    pub fn deinit(self: *Self) void {
        self.pipeline.deinit();
        self.engine.close(self.allocator);
        if (self.temp_db_dir) |dir_name| {
            if (std.Io.Dir.openDirAbsolute(self.io, dir_name, .{})) |d| {
                var dir = d;
                dir.deleteFile(self.io, "builtin.zavdb") catch {};
                dir.close(self.io);
            } else |_| {}
            std.Io.Dir.deleteDirAbsolute(self.io, dir_name) catch {};
            self.allocator.free(dir_name);
        }
        self.allocator.destroy(self);
    }

    pub fn scanner(self: *Self) Scanner {
        return .{
            .ptr = self,
            .scanFileFn = scanFileImpl,
        };
    }

    fn scanFileImpl(
        ptr: *anyopaque,
        io: std.Io,
        file: std.Io.File,
        display_name: []const u8,
        msg_buf: []u8,
    ) Verdict {
        const self: *Self = @ptrCast(@alignCast(ptr));
        const st = file.stat(io) catch |err| {
            const msg = std.fmt.bufPrint(msg_buf, "scan stat failed: {t}", .{err}) catch "scan stat failed";
            return .{ .err = msg };
        };
        const res = self.pipeline.scanFile(file, st, display_name);
        return switch (res.verdict) {
            .clean => .clean,
            .found => blk: {
                const sig = res.nameText();
                const label = if (sig.len > 0) sig else "malware";
                const msg = std.fmt.bufPrint(msg_buf, "malware detected: {s}", .{label}) catch "malware detected";
                break :blk .{ .infected = msg };
            },
            .limited => blk: {
                const msg = std.fmt.bufPrint(msg_buf, "scan limit exceeded", .{}) catch "scan limit exceeded";
                break :blk .{ .err = msg };
            },
        };
    }
} else struct {
    pub fn initFromDb(_: std.mem.Allocator, _: std.Io, _: []const u8) error{ScanDisabled}!*@This() {
        return error.ScanDisabled;
    }
    pub fn initBuiltin(_: std.mem.Allocator, _: std.Io) error{ScanDisabled}!*@This() {
        return error.ScanDisabled;
    }
    pub fn deinit(_: *@This()) void {}
    pub fn scanner(_: *@This()) Scanner {
        unreachable;
    }
};
