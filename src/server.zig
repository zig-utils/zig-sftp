//! SFTP request handling: session state, path confinement, staged writes, and dispatch.
//!
//! The session owns the handle table and the root it is confined to. Transport
//! is the caller's problem - feed it bytes, take its replies - so the same
//! session logic serves an SSH subsystem, a unix socket, or a test buffer.

const std = @import("std");
const mem = std.mem;
const protocol = @import("protocol.zig");
const scanner_mod = @import("scanner.zig");

pub const Status = protocol.Status;
pub const Attributes = protocol.Attributes;
pub const Scanner = scanner_mod.Scanner;
pub const ScanVerdict = scanner_mod.Verdict;

/// Prefix reserved for in-flight staged uploads. Clients cannot read, write,
/// remove, or rename staged files directly, and directory listings omit them.
pub const staged_prefix = ".zig-sftp-stage.";

/// Cap a single READ reply so it always fits well under `protocol.max_packet_len`.
const max_read_chunk: usize = 64 * 1024;

/// A single cached entry for an open directory handle.
pub const DirEntry = struct {
    name: []u8,
    longname: []u8,
    attrs: Attributes,
};

/// An open file or directory, referenced by the opaque handle strings the
/// protocol hands to clients.
pub const Handle = struct {
    id: u32,
    path: []const u8,
    kind: enum { file, directory },
    /// Directory listings are returned in chunks; this survives between the
    /// readdir calls that walk one directory.
    offset: u64 = 0,
    /// Whether a directory has already reported all of its entries, so the
    /// next readdir answers EOF instead of listing again.
    exhausted: bool = false,
    /// Backing open file for file handles served against a real filesystem.
    file: ?std.Io.File = null,
    /// Temporary sibling file receiving writes until CLOSE scans and renames it.
    staged_path: ?[]const u8 = null,
    /// Whether WRITE requests are permitted on this handle.
    writable: bool = false,
    /// Whether WRITE appends to the current end of the staged file.
    append: bool = false,
    /// Optional mode requested by the client in OPEN attrs (masked on promote).
    desired_mode: ?u32 = null,
    /// Snapshot of entries for an OPENDIR handle.
    dir_entries: ?[]DirEntry = null,
};

pub const PathError = error{
    /// The path escapes the session root, or tries to.
    Escapes,
    /// A path that is empty or otherwise unusable.
    Invalid,
};

/// Whether any component of `path` uses the reserved staging prefix.
pub fn isStagedName(path: []const u8) bool {
    var it = mem.splitScalar(u8, path, '/');
    while (it.next()) |part| {
        if (mem.startsWith(u8, part, staged_prefix)) return true;
    }
    return false;
}

/// Resolve a client-supplied path against `root`, refusing anything that
/// leaves it.
///
/// This is the whole security boundary of a file server. Clients send
/// arbitrary strings, and `..` is not the only way out: an absolute path is a
/// second, and a path that normalises to the root's *prefix* rather than the
/// root itself is a third (`/srv/data-evil` starts with `/srv/data`). All
/// three are refused here so no handler has to remember to.
///
/// The returned path is owned by the caller.
pub fn resolveWithin(allocator: mem.Allocator, root: []const u8, requested: []const u8) ![]u8 {
    if (requested.len == 0) return error.Invalid;
    if (mem.indexOfScalar(u8, requested, 0) != null) return error.Invalid;

    // A leading slash is client-relative-to-root, not host-absolute: SFTP
    // clients say "/" meaning the top of what they were given.
    const rel = mem.trimStart(u8, requested, "/");

    const joined = if (rel.len == 0)
        try allocator.dupe(u8, root)
    else
        try std.fs.path.join(allocator, &.{ root, rel });
    // defer, not errdefer: `joined` is temporary on every path, and pairing a
    // manual free with an armed errdefer double-frees it on the refusal path -
    // which is the path a hostile input takes.
    defer allocator.free(joined);

    const normalized = try normalize(allocator, joined);
    errdefer allocator.free(normalized);

    if (!isWithin(root, normalized)) return error.Escapes;
    return normalized;
}

/// Whether `path` is `root` or lives under it.
///
/// Compares on a separator boundary so a sibling whose name merely starts with
/// the root's name is not mistaken for a child.
pub fn isWithin(root: []const u8, path: []const u8) bool {
    const r = mem.trimEnd(u8, root, "/");
    if (!mem.startsWith(u8, path, r)) return false;
    if (path.len == r.len) return true;
    return path[r.len] == '/';
}

/// Build the temporary sibling path for a staged write, verifying that it stays
/// strictly confined inside `root`.
pub fn stagedPathFor(
    allocator: mem.Allocator,
    root: []const u8,
    target_path: []const u8,
    handle_id: u32,
    seq: u64,
) ![]u8 {
    if (!isWithin(root, target_path)) return error.Escapes;
    const parent = std.fs.path.dirname(target_path) orelse return error.Invalid;
    if (!isWithin(root, parent)) return error.Escapes;

    const name = try std.fmt.allocPrint(allocator, "{s}{d}.{x}.tmp", .{ staged_prefix, handle_id, seq });
    defer allocator.free(name);

    const joined = try std.fs.path.join(allocator, &.{ parent, name });
    defer allocator.free(joined);

    const normalized = try normalize(allocator, joined);
    errdefer allocator.free(normalized);
    if (!isWithin(root, normalized)) return error.Escapes;
    return normalized;
}

/// Collapse `.` and `..` lexically, without touching the filesystem.
///
/// Lexical is deliberate: resolving against the filesystem would follow
/// symlinks, and a symlink is exactly how a client escapes a root that only
/// checks the textual path.
fn normalize(allocator: mem.Allocator, path: []const u8) ![]u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(allocator);

    var it = mem.splitScalar(u8, path, '/');
    while (it.next()) |part| {
        if (part.len == 0 or mem.eql(u8, part, ".")) continue;
        if (mem.eql(u8, part, "..")) {
            // Popping past the top is not an error here; the containment check
            // afterwards is what refuses it, and it refuses uniformly.
            if (parts.items.len > 0) _ = parts.pop();
            continue;
        }
        try parts.append(allocator, part);
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const absolute = path.len > 0 and path[0] == '/';
    if (absolute) try out.append(allocator, '/');
    for (parts.items, 0..) |part, i| {
        if (i > 0) try out.append(allocator, '/');
        try out.appendSlice(allocator, part);
    }
    if (out.items.len == 0) try out.append(allocator, if (absolute) '/' else '.');
    return out.toOwnedSlice(allocator);
}

/// Convert a resolved host path back to a client-visible virtual path rooted at `/`.
fn virtualPath(allocator: mem.Allocator, root: []const u8, resolved: []const u8) ![]u8 {
    const r = mem.trimEnd(u8, root, "/");
    if (resolved.len <= r.len) return allocator.dupe(u8, "/");
    return allocator.dupe(u8, resolved[r.len..]);
}

/// One client session: the handle table plus the root it cannot leave.
pub const Session = struct {
    allocator: mem.Allocator,
    root: []const u8,
    io: ?std.Io = null,
    scanner: ?Scanner = null,
    handles: std.AutoHashMapUnmanaged(u32, Handle) = .empty,
    next_handle: u32 = 1,
    stage_seq: u64 = 1,
    /// Set once the client's init has been answered; requests before that are
    /// a protocol violation.
    negotiated: bool = false,

    pub fn init(allocator: mem.Allocator, root: []const u8) Session {
        return .{ .allocator = allocator, .root = root };
    }

    pub fn initWithIo(allocator: mem.Allocator, io: std.Io, root: []const u8, scanner: ?Scanner) Session {
        return .{
            .allocator = allocator,
            .root = root,
            .io = io,
            .scanner = scanner,
        };
    }

    pub fn deinit(self: *Session) void {
        var it = self.handles.valueIterator();
        while (it.next()) |h| self.releaseHandleResources(h);
        self.handles.deinit(self.allocator);
    }

    fn releaseHandleResources(self: *Session, h: *Handle) void {
        if (h.file) |f| {
            if (self.io) |io| f.close(io);
            h.file = null;
        }
        if (h.staged_path) |sp| {
            // Abandoning an open write handle (e.g. client disconnect before CLOSE)
            // must remove the temporary staged file so unscanned data never lingers.
            if (self.io) |io| std.Io.Dir.deleteFileAbsolute(io, sp) catch {};
            self.allocator.free(sp);
            h.staged_path = null;
        }
        if (h.dir_entries) |entries| {
            for (entries) |e| {
                self.allocator.free(e.name);
                self.allocator.free(e.longname);
            }
            self.allocator.free(entries);
            h.dir_entries = null;
        }
        self.allocator.free(h.path);
    }

    /// Register an open object. Takes ownership of `path`.
    pub fn addHandle(self: *Session, path: []u8, kind: @FieldType(Handle, "kind")) !u32 {
        const id = self.next_handle;
        self.next_handle += 1;
        try self.handles.put(self.allocator, id, .{ .id = id, .path = path, .kind = kind });
        return id;
    }

    pub fn getHandle(self: *Session, id: u32) ?*Handle {
        return self.handles.getPtr(id);
    }

    /// Close a handle. Returns false for an unknown id, which is a client
    /// error rather than a server one - a double close must not be fatal.
    pub fn closeHandle(self: *Session, id: u32) bool {
        if (self.handles.fetchRemove(id)) |kv| {
            var h = kv.value;
            self.releaseHandleResources(&h);
            return true;
        }
        return false;
    }

    pub fn openCount(self: Session) usize {
        return self.handles.count();
    }

    /// Resolve a client path against this session's root.
    pub fn resolve(self: *Session, requested: []const u8) ![]u8 {
        return resolveWithin(self.allocator, self.root, requested);
    }

    /// Resolve a client path and also verify that the resolved real path (or its
    /// existing parent for new files) does not escape `root` through a symlink.
    fn resolveRealConfined(self: *Session, io: std.Io, requested: []const u8, must_exist: bool) ![]u8 {
        const resolved = try self.resolve(requested);
        errdefer self.allocator.free(resolved);

        if (isStagedName(resolved)) return error.AccessDenied;

        const real_root = try std.Io.Dir.realPathFileAbsoluteAlloc(io, self.root, self.allocator);
        defer self.allocator.free(real_root);

        if (must_exist) {
            const real_target = try std.Io.Dir.realPathFileAbsoluteAlloc(io, resolved, self.allocator);
            defer self.allocator.free(real_target);
            if (!isWithin(real_root, real_target)) return error.Escapes;
        } else {
            const parent = std.fs.path.dirname(resolved) orelse return error.Invalid;
            const real_parent = try std.Io.Dir.realPathFileAbsoluteAlloc(io, parent, self.allocator);
            defer self.allocator.free(real_parent);
            if (!isWithin(real_root, real_parent)) return error.Escapes;

            // If the target itself already exists as a symlink, verify its target too.
            if (std.Io.Dir.realPathFileAbsoluteAlloc(io, resolved, self.allocator)) |real_existing| {
                defer self.allocator.free(real_existing);
                if (!isWithin(real_root, real_existing)) return error.Escapes;
            } else |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            }
        }

        return resolved;
    }

    /// Serve SFTP packets from `in_file` and write replies to `out_file` until EOF.
    pub fn serveStream(self: *Session, in_file: std.Io.File, out_file: std.Io.File) !void {
        const io = self.io orelse return error.MissingIo;
        var in_buf: std.ArrayList(u8) = .empty;
        defer in_buf.deinit(self.allocator);
        var out_buf: std.ArrayList(u8) = .empty;
        defer out_buf.deinit(self.allocator);

        var chunk: [16 * 1024]u8 = undefined;
        while (true) {
            var vecs = [_][]u8{&chunk};
            const n = in_file.readStreaming(io, &vecs) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            if (n == 0) break;
            try in_buf.appendSlice(self.allocator, chunk[0..n]);

            while (true) {
                const maybe_pkt = protocol.parse(in_buf.items) catch |err| switch (err) {
                    error.Truncated, error.TooLarge => return err,
                };
                const pkt = maybe_pkt orelse break;

                out_buf.clearRetainingCapacity();
                try self.handlePacket(pkt, &out_buf);
                if (out_buf.items.len > 0) {
                    try out_file.writeStreamingAll(io, out_buf.items);
                }

                const remaining = in_buf.items.len - pkt.consumed;
                if (remaining > 0) {
                    mem.copyForwards(u8, in_buf.items[0..remaining], in_buf.items[pkt.consumed..]);
                }
                in_buf.shrinkRetainingCapacity(remaining);
            }
        }
    }

    /// Process a single parsed SFTP packet and append the response packet(s) to `out`.
    pub fn handlePacket(self: *Session, pkt: protocol.Packet, out: *std.ArrayList(u8)) !void {
        if (pkt.type == .init) {
            var r = protocol.Reader.init(pkt.body);
            const client_ver = r.u32be() catch return;
            self.negotiated = true;
            try protocol.writeVersion(self.allocator, out, negotiateVersion(client_ver));
            return;
        }

        var r = protocol.Reader.init(pkt.body);
        const request_id = r.u32be() catch return;

        if (!self.negotiated) {
            try protocol.writeStatusWithMessage(self.allocator, out, request_id, .bad_message, "Session not initialized");
            return;
        }

        const io = self.io orelse {
            try protocol.writeStatusWithMessage(self.allocator, out, request_id, .failure, "Session has no filesystem I/O");
            return;
        };

        switch (pkt.type) {
            .realpath => try self.handleRealpath(io, request_id, &r, out),
            .stat, .lstat => try self.handleStat(io, request_id, &r, out),
            .fstat => try self.handleFstat(io, request_id, &r, out),
            .open => try self.handleOpen(io, request_id, &r, out),
            .read => try self.handleRead(io, request_id, &r, out),
            .write => try self.handleWrite(io, request_id, &r, out),
            .close => try self.handleClose(io, request_id, &r, out),
            .opendir => try self.handleOpendir(io, request_id, &r, out),
            .readdir => try self.handleReaddir(request_id, &r, out),
            .remove => try self.handleRemove(io, request_id, &r, out),
            .mkdir => try self.handleMkdir(io, request_id, &r, out),
            .rmdir => try self.handleRmdir(io, request_id, &r, out),
            .rename => try self.handleRename(io, request_id, &r, out),
            .setstat => try self.handleSetstat(io, request_id, &r, out),
            .fsetstat => try self.handleFsetstat(io, request_id, &r, out),
            else => try protocol.writeStatus(self.allocator, out, request_id, .op_unsupported),
        }
    }

    fn handleRealpath(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const raw_path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const req = if (raw_path.len == 0) "." else raw_path;
        const resolved = self.resolve(req) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer self.allocator.free(resolved);

        if (isStagedName(resolved)) {
            try protocol.writeStatus(self.allocator, out, request_id, .permission_denied);
            return;
        }

        const vpath = try virtualPath(self.allocator, self.root, resolved);
        defer self.allocator.free(vpath);

        const attrs = statAbsolute(io, resolved) catch Attributes{};
        const entry = [_]protocol.NameEntry{.{
            .filename = vpath,
            .longname = vpath,
            .attrs = attrs,
        }};
        try protocol.writeNames(self.allocator, out, request_id, &entry);
    }

    fn handleStat(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const resolved = self.resolveRealConfined(io, path, true) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer self.allocator.free(resolved);

        const attrs = statAbsolute(io, resolved) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        try protocol.writeAttrs(self.allocator, out, request_id, attrs);
    }

    fn handleFstat(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const handle_bytes = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const id = decodeHandleId(handle_bytes) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        const h = self.getHandle(id) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        if (h.file) |f| {
            const st = f.stat(io) catch |err| {
                try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
                return;
            };
            try protocol.writeAttrs(self.allocator, out, request_id, attrsFromStat(st));
            return;
        }
        const attrs = statAbsolute(io, h.path) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        try protocol.writeAttrs(self.allocator, out, request_id, attrs);
    }

    fn handleOpen(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const filename = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const pflags = r.u32be() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const attrs = r.attributes() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };

        const want_write = (pflags & (protocol.OpenFlags.write | protocol.OpenFlags.creat | protocol.OpenFlags.trunc | protocol.OpenFlags.append)) != 0;

        if (!want_write) {
            const resolved = self.resolveRealConfined(io, filename, true) catch |err| {
                try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
                return;
            };
            errdefer self.allocator.free(resolved);

            const file = std.Io.Dir.openFileAbsolute(io, resolved, .{ .mode = .read_only }) catch |err| {
                self.allocator.free(resolved);
                try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
                return;
            };
            errdefer file.close(io);

            const id = try self.addHandle(resolved, .file);
            if (self.getHandle(id)) |h| {
                h.file = file;
                h.writable = false;
            }
            var hbuf: [4]u8 = undefined;
            encodeHandleId(&hbuf, id);
            try protocol.writeHandle(self.allocator, out, request_id, &hbuf);
            return;
        }

        // Write path: target must be inside root and its parent directory must exist inside root.
        const resolved = self.resolveRealConfined(io, filename, false) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        errdefer self.allocator.free(resolved);

        // Honour CREAT+EXCL atomically-ish before staging.
        const want_creat = (pflags & protocol.OpenFlags.creat) != 0;
        const want_excl = (pflags & protocol.OpenFlags.excl) != 0;
        const want_trunc = (pflags & protocol.OpenFlags.trunc) != 0;
        const want_append = (pflags & protocol.OpenFlags.append) != 0;

        const target_exists = blk: {
            std.Io.Dir.accessAbsolute(io, resolved, .{}) catch |err| switch (err) {
                error.FileNotFound => break :blk false,
                else => {
                    self.allocator.free(resolved);
                    try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
                    return;
                },
            };
            break :blk true;
        };

        if (want_creat and want_excl and target_exists) {
            self.allocator.free(resolved);
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        }
        if (!want_creat and !target_exists) {
            self.allocator.free(resolved);
            try protocol.writeStatus(self.allocator, out, request_id, .no_such_file);
            return;
        }

        const handle_id = self.next_handle;
        const seq = self.stage_seq;
        self.stage_seq += 1;

        const staged = stagedPathFor(self.allocator, self.root, resolved, handle_id, seq) catch |err| {
            self.allocator.free(resolved);
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        errdefer self.allocator.free(staged);

        const staged_file = std.Io.Dir.createFileAbsolute(io, staged, .{
            .read = true,
            .truncate = true,
            .exclusive = true,
        }) catch |err| {
            self.allocator.free(staged);
            self.allocator.free(resolved);
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        errdefer {
            staged_file.close(io);
            std.Io.Dir.deleteFileAbsolute(io, staged) catch {};
        }

        // Preserve existing contents if modifying/appending without truncate.
        if (target_exists and !want_trunc) {
            if (std.Io.Dir.openFileAbsolute(io, resolved, .{ .mode = .read_only })) |existing| {
                defer existing.close(io);
                var copy_buf: [16 * 1024]u8 = undefined;
                var off: u64 = 0;
                while (true) {
                    const got = existing.readPositionalAll(io, &copy_buf, off) catch break;
                    if (got == 0) break;
                    try staged_file.writePositionalAll(io, copy_buf[0..got], off);
                    off += got;
                }
            } else |_| {}
        }

        const id = try self.addHandle(resolved, .file);
        if (self.getHandle(id)) |h| {
            h.file = staged_file;
            h.staged_path = staged;
            h.writable = true;
            h.append = want_append;
            h.desired_mode = attrs.permissions;
        }

        var hbuf: [4]u8 = undefined;
        encodeHandleId(&hbuf, id);
        try protocol.writeHandle(self.allocator, out, request_id, &hbuf);
    }

    fn handleRead(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const handle_bytes = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const offset = r.u64be() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const req_len = r.u32be() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };

        const id = decodeHandleId(handle_bytes) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        const h = self.getHandle(id) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        if (h.kind != .file) {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        }
        const f = h.file orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };

        const to_read = @min(@as(usize, req_len), max_read_chunk);
        const buf = try self.allocator.alloc(u8, to_read);
        defer self.allocator.free(buf);

        const got = f.readPositionalAll(io, buf, offset) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        if (got == 0) {
            try protocol.writeStatus(self.allocator, out, request_id, .eof);
            return;
        }
        try protocol.writeData(self.allocator, out, request_id, buf[0..got]);
    }

    fn handleWrite(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const handle_bytes = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const offset = r.u64be() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const data = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };

        const id = decodeHandleId(handle_bytes) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        const h = self.getHandle(id) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        if (h.kind != .file or !h.writable) {
            try protocol.writeStatus(self.allocator, out, request_id, .permission_denied);
            return;
        }
        const f = h.file orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };

        const write_offset = if (h.append) blk: {
            const st = f.stat(io) catch |err| {
                try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
                return;
            };
            break :blk st.size;
        } else offset;

        f.writePositionalAll(io, data, write_offset) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        try protocol.writeStatus(self.allocator, out, request_id, .ok);
    }

    fn handleClose(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const handle_bytes = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const id = decodeHandleId(handle_bytes) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        const kv = self.handles.fetchRemove(id) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        var h = kv.value;

        // Non-staged handles simply release resources and reply OK.
        if (!h.writable or h.staged_path == null) {
            self.releaseHandleResources(&h);
            try protocol.writeStatus(self.allocator, out, request_id, .ok);
            return;
        }

        const staged = h.staged_path.?;
        const target = h.path;
        var msg_buf: [256]u8 = undefined;

        // Scan the open staged file BEFORE closing or renaming so there is no
        // TOCTOU window and nothing ever appears at `target` until clean.
        if (self.scanner) |sc| {
            if (h.file) |f| {
                switch (sc.scanFile(io, f, std.fs.path.basename(target), &msg_buf)) {
                    .clean => {},
                    .infected => |reason| {
                        self.releaseHandleResources(&h);
                        try protocol.writeStatusWithMessage(self.allocator, out, request_id, .failure, reason);
                        return;
                    },
                    .err => |reason| {
                        self.releaseHandleResources(&h);
                        try protocol.writeStatusWithMessage(self.allocator, out, request_id, .failure, reason);
                        return;
                    },
                }
            }
        }

        // Apply requested file permissions (never setuid/setgid/sticky).
        if (h.desired_mode) |mode| {
            if (h.file) |f| {
                f.setPermissions(io, .fromMode(@intCast(mode & 0o0777))) catch {};
            }
        }

        // Close the staged file descriptor before renaming.
        if (h.file) |f| {
            f.close(io);
            h.file = null;
        }

        // Re-check confinement for both staged and target before atomic rename.
        const confined = blk: {
            if (!isWithin(self.root, staged) or !isWithin(self.root, target)) break :blk false;
            const real_root = std.Io.Dir.realPathFileAbsoluteAlloc(io, self.root, self.allocator) catch break :blk false;
            defer self.allocator.free(real_root);
            const parent = std.fs.path.dirname(target) orelse break :blk false;
            const real_parent = std.Io.Dir.realPathFileAbsoluteAlloc(io, parent, self.allocator) catch break :blk false;
            defer self.allocator.free(real_parent);
            break :blk isWithin(real_root, real_parent);
        };
        if (!confined) {
            self.releaseHandleResources(&h);
            try protocol.writeStatusWithMessage(self.allocator, out, request_id, .permission_denied, "Path escapes root");
            return;
        }

        std.Io.Dir.renameAbsolute(staged, target, io) catch |err| {
            self.releaseHandleResources(&h);
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };

        // Rename succeeded; clear staged_path so releaseHandleResources does not delete it.
        self.allocator.free(staged);
        h.staged_path = null;
        self.releaseHandleResources(&h);
        try protocol.writeStatus(self.allocator, out, request_id, .ok);
    }

    fn handleOpendir(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const resolved = self.resolveRealConfined(io, path, true) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        errdefer self.allocator.free(resolved);

        var dir = std.Io.Dir.openDirAbsolute(io, resolved, .{ .iterate = true }) catch |err| {
            self.allocator.free(resolved);
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer dir.close(io);

        var entries: std.ArrayList(DirEntry) = .empty;
        errdefer {
            for (entries.items) |e| {
                self.allocator.free(e.name);
                self.allocator.free(e.longname);
            }
            entries.deinit(self.allocator);
        }

        var it = dir.iterate();
        while (it.next(io) catch null) |ent| {
            // Hide in-flight staged upload files from clients.
            if (mem.startsWith(u8, ent.name, staged_prefix)) continue;
            const name_copy = try self.allocator.dupe(u8, ent.name);
            errdefer self.allocator.free(name_copy);
            const long_copy = try self.allocator.dupe(u8, ent.name);
            errdefer self.allocator.free(long_copy);
            const attrs = if (dir.statFile(io, ent.name, .{})) |st| attrsFromStat(st) else |_| Attributes{};
            try entries.append(self.allocator, .{
                .name = name_copy,
                .longname = long_copy,
                .attrs = attrs,
            });
        }

        const owned_entries = try entries.toOwnedSlice(self.allocator);
        errdefer {
            for (owned_entries) |e| {
                self.allocator.free(e.name);
                self.allocator.free(e.longname);
            }
            self.allocator.free(owned_entries);
        }

        const id = try self.addHandle(resolved, .directory);
        if (self.getHandle(id)) |h| {
            h.dir_entries = owned_entries;
        }
        var hbuf: [4]u8 = undefined;
        encodeHandleId(&hbuf, id);
        try protocol.writeHandle(self.allocator, out, request_id, &hbuf);
    }

    fn handleReaddir(self: *Session, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const handle_bytes = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const id = decodeHandleId(handle_bytes) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        const h = self.getHandle(id) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        if (h.kind != .directory) {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        }
        if (h.exhausted) {
            try protocol.writeStatus(self.allocator, out, request_id, .eof);
            return;
        }
        const entries = h.dir_entries orelse &[_]DirEntry{};
        if (entries.len == 0) {
            h.exhausted = true;
            try protocol.writeStatus(self.allocator, out, request_id, .eof);
            return;
        }

        const names = try self.allocator.alloc(protocol.NameEntry, entries.len);
        defer self.allocator.free(names);
        for (entries, 0..) |e, i| {
            names[i] = .{ .filename = e.name, .longname = e.longname, .attrs = e.attrs };
        }
        h.exhausted = true;
        try protocol.writeNames(self.allocator, out, request_id, names);
    }

    fn handleRemove(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const resolved = self.resolveRealConfined(io, path, true) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer self.allocator.free(resolved);

        std.Io.Dir.deleteFileAbsolute(io, resolved) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        try protocol.writeStatus(self.allocator, out, request_id, .ok);
    }

    fn handleMkdir(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        _ = r.attributes() catch {};
        const resolved = self.resolveRealConfined(io, path, false) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer self.allocator.free(resolved);

        std.Io.Dir.createDirAbsolute(io, resolved, .default_dir) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        try protocol.writeStatus(self.allocator, out, request_id, .ok);
    }

    fn handleRmdir(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const resolved = self.resolveRealConfined(io, path, true) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer self.allocator.free(resolved);

        if (mem.eql(u8, mem.trimEnd(u8, resolved, "/"), mem.trimEnd(u8, self.root, "/"))) {
            try protocol.writeStatus(self.allocator, out, request_id, .permission_denied);
            return;
        }

        std.Io.Dir.deleteDirAbsolute(io, resolved) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        try protocol.writeStatus(self.allocator, out, request_id, .ok);
    }

    fn handleRename(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const old_path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const new_path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const old_resolved = self.resolveRealConfined(io, old_path, true) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer self.allocator.free(old_resolved);

        const new_resolved = self.resolveRealConfined(io, new_path, false) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer self.allocator.free(new_resolved);

        std.Io.Dir.renameAbsolute(old_resolved, new_resolved, io) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        try protocol.writeStatus(self.allocator, out, request_id, .ok);
    }

    fn handleSetstat(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const path = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const attrs = r.attributes() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const resolved = self.resolveRealConfined(io, path, true) catch |err| {
            try protocol.writeStatus(self.allocator, out, request_id, statusForError(err));
            return;
        };
        defer self.allocator.free(resolved);

        if (attrs.permissions) |mode| {
            if (std.Io.Dir.openFileAbsolute(io, resolved, .{ .mode = .read_only })) |f| {
                defer f.close(io);
                f.setPermissions(io, .fromMode(@intCast(mode & 0o0777))) catch {};
            } else |_| {}
        }
        try protocol.writeStatus(self.allocator, out, request_id, .ok);
    }

    fn handleFsetstat(self: *Session, io: std.Io, request_id: u32, r: *protocol.Reader, out: *std.ArrayList(u8)) !void {
        const handle_bytes = r.string() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const attrs = r.attributes() catch {
            try protocol.writeStatus(self.allocator, out, request_id, .bad_message);
            return;
        };
        const id = decodeHandleId(handle_bytes) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        const h = self.getHandle(id) orelse {
            try protocol.writeStatus(self.allocator, out, request_id, .failure);
            return;
        };
        if (attrs.permissions) |mode| {
            h.desired_mode = mode;
            if (h.file) |f| {
                f.setPermissions(io, .fromMode(@intCast(mode & 0o0777))) catch {};
            }
        }
        try protocol.writeStatus(self.allocator, out, request_id, .ok);
    }
};

fn encodeHandleId(buf: *[4]u8, id: u32) void {
    mem.writeInt(u32, buf, id, .big);
}

fn decodeHandleId(bytes: []const u8) ?u32 {
    if (bytes.len != 4) return null;
    return mem.readInt(u32, bytes[0..4], .big);
}

fn statAbsolute(io: std.Io, abs_path: []const u8) !Attributes {
    if (std.Io.Dir.openFileAbsolute(io, abs_path, .{ .mode = .read_only })) |f| {
        defer f.close(io);
        return attrsFromStat(try f.stat(io));
    } else |err| switch (err) {
        error.IsDir => {
            var d = try std.Io.Dir.openDirAbsolute(io, abs_path, .{});
            defer d.close(io);
            return attrsFromStat(try d.stat(io));
        },
        else => return err,
    }
}

fn attrsFromStat(st: std.Io.File.Stat) Attributes {
    const type_bits: u32 = switch (st.kind) {
        .directory => 0o040000,
        .sym_link => 0o120000,
        else => 0o100000,
    };
    const mode: u32 = type_bits | (@as(u32, @intCast(st.permissions.toMode())) & 0o7777);
    const mtime_sec: i64 = st.mtime.toSeconds();
    const atime_sec: i64 = if (st.atime) |a| a.toSeconds() else mtime_sec;
    return .{
        .size = st.size,
        .permissions = mode,
        .atime = if (atime_sec > 0) @intCast(@min(atime_sec, std.math.maxInt(u32))) else 0,
        .mtime = if (mtime_sec > 0) @intCast(@min(mtime_sec, std.math.maxInt(u32))) else 0,
    };
}

/// Map an operating-system error onto the protocol status a client expects.
///
/// Clients branch on these codes, so collapsing everything to `failure` makes
/// ordinary situations - a missing file during a probe - look like server
/// faults.
pub fn statusForError(err: anyerror) Status {
    return switch (err) {
        error.FileNotFound, error.BadPathName => .no_such_file,
        error.AccessDenied, error.PermissionDenied => .permission_denied,
        error.Escapes => .permission_denied,
        error.Invalid => .bad_message,
        error.IsDir, error.NotDir, error.DirNotEmpty, error.PathAlreadyExists => .failure,
        else => .failure,
    };
}

/// The version the server agrees on: the lower of ours and the client's, since
/// a server must never claim to speak a version the client did not offer.
pub fn negotiateVersion(client_version: u32) u32 {
    return @min(client_version, protocol.version);
}

const testing = std.testing;

test "resolves an ordinary path under the root" {
    const allocator = testing.allocator;
    const p = try resolveWithin(allocator, "/srv/data", "docs/a.txt");
    defer allocator.free(p);
    try testing.expectEqualStrings("/srv/data/docs/a.txt", p);
}

test "treats a leading slash as relative to the root" {
    const allocator = testing.allocator;
    const p = try resolveWithin(allocator, "/srv/data", "/docs/a.txt");
    defer allocator.free(p);
    try testing.expectEqualStrings("/srv/data/docs/a.txt", p);
}

test "refuses to climb out with .." {
    const allocator = testing.allocator;
    try testing.expectError(error.Escapes, resolveWithin(allocator, "/srv/data", "../etc/passwd"));
    try testing.expectError(error.Escapes, resolveWithin(allocator, "/srv/data", "docs/../../etc/passwd"));
    try testing.expectError(error.Escapes, resolveWithin(allocator, "/srv/data", "/../../etc/shadow"));
}

test "collapses .. that stays inside" {
    const allocator = testing.allocator;
    const p = try resolveWithin(allocator, "/srv/data", "docs/../images/x.png");
    defer allocator.free(p);
    try testing.expectEqualStrings("/srv/data/images/x.png", p);
}

test "root itself resolves" {
    const allocator = testing.allocator;
    for ([_][]const u8{ "/", ".", "" }) |req| {
        if (req.len == 0) {
            try testing.expectError(error.Invalid, resolveWithin(allocator, "/srv/data", req));
            continue;
        }
        const p = try resolveWithin(allocator, "/srv/data", req);
        defer allocator.free(p);
        try testing.expectEqualStrings("/srv/data", p);
    }
}

test "a sibling sharing the root's prefix is not inside it" {
    try testing.expect(!isWithin("/srv/data", "/srv/data-evil/secret"));
    try testing.expect(isWithin("/srv/data", "/srv/data/ok"));
    try testing.expect(isWithin("/srv/data", "/srv/data"));
    try testing.expect(isWithin("/srv/data/", "/srv/data/ok"));
}

test "dot segments are removed" {
    const allocator = testing.allocator;
    const p = try resolveWithin(allocator, "/srv/data", "./docs/./a.txt");
    defer allocator.free(p);
    try testing.expectEqualStrings("/srv/data/docs/a.txt", p);
}

test "staged paths stay confined inside the root" {
    const allocator = testing.allocator;
    const sp = try stagedPathFor(allocator, "/srv/data", "/srv/data/sub/report.pdf", 7, 1);
    defer allocator.free(sp);
    try testing.expect(isWithin("/srv/data", sp));
    try testing.expect(isStagedName(sp));
    try testing.expectError(error.Escapes, stagedPathFor(allocator, "/srv/data", "/srv/data-evil/x", 1, 1));
    try testing.expectError(error.Escapes, stagedPathFor(allocator, "/srv/data", "/etc/passwd", 1, 1));
}

test "handles are issued, found, and closed" {
    const allocator = testing.allocator;
    var s = Session.init(allocator, "/srv/data");
    defer s.deinit();

    const id = try s.addHandle(try allocator.dupe(u8, "/srv/data/a.txt"), .file);
    try testing.expectEqual(@as(usize, 1), s.openCount());
    try testing.expectEqualStrings("/srv/data/a.txt", s.getHandle(id).?.path);

    try testing.expect(s.closeHandle(id));
    try testing.expectEqual(@as(usize, 0), s.openCount());
    try testing.expect(!s.closeHandle(id));
    try testing.expectEqual(@as(?*Handle, null), s.getHandle(id));
}

test "handle ids are not reused after close" {
    const allocator = testing.allocator;
    var s = Session.init(allocator, "/srv/data");
    defer s.deinit();

    const first = try s.addHandle(try allocator.dupe(u8, "/srv/data/a"), .file);
    _ = s.closeHandle(first);
    const second = try s.addHandle(try allocator.dupe(u8, "/srv/data/b"), .file);

    try testing.expect(first != second);
}

test "session frees the paths of handles left open" {
    const allocator = testing.allocator;
    var s = Session.init(allocator, "/srv/data");
    _ = try s.addHandle(try allocator.dupe(u8, "/srv/data/leaked"), .file);
    _ = try s.addHandle(try allocator.dupe(u8, "/srv/data/dir"), .directory);
    s.deinit();
}

test "os errors map to the status clients branch on" {
    try testing.expectEqual(Status.no_such_file, statusForError(error.FileNotFound));
    try testing.expectEqual(Status.permission_denied, statusForError(error.AccessDenied));
    try testing.expectEqual(Status.permission_denied, statusForError(error.Escapes));
    try testing.expectEqual(Status.bad_message, statusForError(error.Invalid));
    try testing.expectEqual(Status.failure, statusForError(error.Unexpected));
}

test "version negotiation never exceeds what the client offered" {
    try testing.expectEqual(@as(u32, 3), negotiateVersion(3));
    try testing.expectEqual(@as(u32, 3), negotiateVersion(6));
    try testing.expectEqual(@as(u32, 2), negotiateVersion(2));
}

const eicar_test_string = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

const EicarTestScanner = struct {
    fn scan(
        _: *anyopaque,
        io: std.Io,
        file: std.Io.File,
        _: []const u8,
        msg_buf: []u8,
    ) ScanVerdict {
        var buf: [4096]u8 = undefined;
        const n = file.readPositionalAll(io, &buf, 0) catch return .{ .err = "read failed" };
        if (mem.indexOf(u8, buf[0..n], eicar_test_string) != null) {
            const msg = std.fmt.bufPrint(msg_buf, "malware detected: Eicar-Test-Signature", .{}) catch "malware detected";
            return .{ .infected = msg };
        }
        return .clean;
    }

    fn interface(self: *@This()) Scanner {
        return .{ .ptr = self, .scanFileFn = scan };
    }
};

fn sendPacket(
    allocator: mem.Allocator,
    session: *Session,
    pkt_type: protocol.PacketType,
    body: []const u8,
) !std.ArrayList(u8) {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try session.handlePacket(.{ .type = pkt_type, .body = body, .consumed = body.len + 5 }, &out);
    return out;
}

fn negotiateTestSession(allocator: mem.Allocator, session: *Session) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    var w = protocol.Writer.init(allocator, &body);
    try w.u32be(3);
    var resp = try sendPacket(allocator, session, .init, body.items);
    defer resp.deinit(allocator);
    const pkt = (try protocol.parse(resp.items)).?;
    try testing.expectEqual(protocol.PacketType.version, pkt.type);
}

test "staged write at offsets promotes clean files on CLOSE and deletes infected files" {
    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const root_path = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(root_path);

    var mock_scanner: EicarTestScanner = .{};
    var session = Session.initWithIo(allocator, io, root_path, mock_scanner.interface());
    defer session.deinit();

    try negotiateTestSession(allocator, &session);

    // 1. Upload a clean file with out-of-order positional WRITE packets.
    var handle_bytes: [4]u8 = undefined;
    {
        var open_body: std.ArrayList(u8) = .empty;
        defer open_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &open_body);
        try w.u32be(1);
        try w.string("hello.txt");
        try w.u32be(protocol.OpenFlags.write | protocol.OpenFlags.creat | protocol.OpenFlags.trunc);
        try w.attributes(.{ .permissions = 0o644 });

        var resp = try sendPacket(allocator, &session, .open, open_body.items);
        defer resp.deinit(allocator);
        const pkt = (try protocol.parse(resp.items)).?;
        try testing.expectEqual(protocol.PacketType.handle, pkt.type);
        var r = protocol.Reader.init(pkt.body);
        try testing.expectEqual(@as(u32, 1), try r.u32be());
        const hb = try r.string();
        try testing.expectEqual(@as(usize, 4), hb.len);
        @memcpy(&handle_bytes, hb);
    }

    // Write second half first (offset 6), then first half (offset 0).
    for ([_]struct { id: u32, off: u64, data: []const u8 }{
        .{ .id = 2, .off = 6, .data = "world!" },
        .{ .id = 3, .off = 0, .data = "hello " },
    }) |part| {
        var wr_body: std.ArrayList(u8) = .empty;
        defer wr_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &wr_body);
        try w.u32be(part.id);
        try w.string(&handle_bytes);
        try w.u64be(part.off);
        try w.string(part.data);

        var resp = try sendPacket(allocator, &session, .write, wr_body.items);
        defer resp.deinit(allocator);
        const pkt = (try protocol.parse(resp.items)).?;
        try testing.expectEqual(protocol.PacketType.status, pkt.type);
        var r = protocol.Reader.init(pkt.body);
        try testing.expectEqual(part.id, try r.u32be());
        try testing.expectEqual(@as(u32, @backingInt(Status.ok)), try r.u32be());
    }

    // Before CLOSE, target file must NOT exist yet.
    try testing.expectError(error.FileNotFound, tmp.dir.access(io, "hello.txt", .{}));

    // CLOSE scans and renames the staged file into place.
    {
        var close_body: std.ArrayList(u8) = .empty;
        defer close_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &close_body);
        try w.u32be(4);
        try w.string(&handle_bytes);

        var resp = try sendPacket(allocator, &session, .close, close_body.items);
        defer resp.deinit(allocator);
        const pkt = (try protocol.parse(resp.items)).?;
        try testing.expectEqual(protocol.PacketType.status, pkt.type);
        var r = protocol.Reader.init(pkt.body);
        try testing.expectEqual(@as(u32, 4), try r.u32be());
        try testing.expectEqual(@as(u32, @backingInt(Status.ok)), try r.u32be());
    }

    var content_buf: [64]u8 = undefined;
    const f = try tmp.dir.openFile(io, "hello.txt", .{});
    defer f.close(io);
    const read_n = try f.readPositionalAll(io, &content_buf, 0);
    try testing.expectEqualStrings("hello world!", content_buf[0..read_n]);

    // 2. Upload EICAR: CLOSE must fail with SSH_FX_FAILURE + message, and neither
    // the target nor any staged file may remain on disk.
    {
        var open_body: std.ArrayList(u8) = .empty;
        defer open_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &open_body);
        try w.u32be(5);
        try w.string("eicar.com");
        try w.u32be(protocol.OpenFlags.write | protocol.OpenFlags.creat | protocol.OpenFlags.trunc);
        try w.attributes(.{});
        var resp = try sendPacket(allocator, &session, .open, open_body.items);
        defer resp.deinit(allocator);
        const pkt = (try protocol.parse(resp.items)).?;
        var r = protocol.Reader.init(pkt.body);
        _ = try r.u32be();
        @memcpy(&handle_bytes, try r.string());
    }
    {
        var wr_body: std.ArrayList(u8) = .empty;
        defer wr_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &wr_body);
        try w.u32be(6);
        try w.string(&handle_bytes);
        try w.u64be(0);
        try w.string(eicar_test_string);
        var resp = try sendPacket(allocator, &session, .write, wr_body.items);
        defer resp.deinit(allocator);
    }
    {
        var close_body: std.ArrayList(u8) = .empty;
        defer close_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &close_body);
        try w.u32be(7);
        try w.string(&handle_bytes);
        var resp = try sendPacket(allocator, &session, .close, close_body.items);
        defer resp.deinit(allocator);
        const pkt = (try protocol.parse(resp.items)).?;
        try testing.expectEqual(protocol.PacketType.status, pkt.type);
        var r = protocol.Reader.init(pkt.body);
        try testing.expectEqual(@as(u32, 7), try r.u32be());
        try testing.expectEqual(@as(u32, @backingInt(Status.failure)), try r.u32be());
        const msg = try r.string();
        try testing.expect(mem.indexOf(u8, msg, "Eicar-Test-Signature") != null);
    }

    try testing.expectError(error.FileNotFound, tmp.dir.access(io, "eicar.com", .{}));
    // Verify no leftover staged temp files remain in root.
    var it = tmp.dir.iterate();
    while (try it.next(io)) |ent| {
        try testing.expect(!mem.startsWith(u8, ent.name, staged_prefix));
    }
}

test "in-process ZavScanner rejects EICAR and accepts clean uploads" {
    if (!scanner_mod.has_zav) return;

    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const root_path = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(root_path);

    const zav_scanner = try scanner_mod.ZavScanner.initBuiltin(allocator, io);
    defer zav_scanner.deinit();

    var session = Session.initWithIo(allocator, io, root_path, zav_scanner.scanner());
    defer session.deinit();
    try negotiateTestSession(allocator, &session);

    // Upload EICAR through the real zig-anti-virus engine.
    var handle_bytes: [4]u8 = undefined;
    {
        var open_body: std.ArrayList(u8) = .empty;
        defer open_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &open_body);
        try w.u32be(1);
        try w.string("eicar.bin");
        try w.u32be(protocol.OpenFlags.write | protocol.OpenFlags.creat | protocol.OpenFlags.trunc);
        try w.attributes(.{});
        var resp = try sendPacket(allocator, &session, .open, open_body.items);
        defer resp.deinit(allocator);
        const pkt = (try protocol.parse(resp.items)).?;
        var r = protocol.Reader.init(pkt.body);
        _ = try r.u32be();
        @memcpy(&handle_bytes, try r.string());
    }
    {
        var wr_body: std.ArrayList(u8) = .empty;
        defer wr_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &wr_body);
        try w.u32be(2);
        try w.string(&handle_bytes);
        try w.u64be(0);
        try w.string(eicar_test_string);
        var resp = try sendPacket(allocator, &session, .write, wr_body.items);
        defer resp.deinit(allocator);
    }
    {
        var close_body: std.ArrayList(u8) = .empty;
        defer close_body.deinit(allocator);
        var w = protocol.Writer.init(allocator, &close_body);
        try w.u32be(3);
        try w.string(&handle_bytes);
        var resp = try sendPacket(allocator, &session, .close, close_body.items);
        defer resp.deinit(allocator);
        const pkt = (try protocol.parse(resp.items)).?;
        var r = protocol.Reader.init(pkt.body);
        try testing.expectEqual(@as(u32, 3), try r.u32be());
        try testing.expectEqual(@as(u32, @backingInt(Status.failure)), try r.u32be());
        const msg = try r.string();
        try testing.expect(mem.indexOf(u8, msg, "malware detected") != null);
    }
    try testing.expectError(error.FileNotFound, tmp.dir.access(io, "eicar.bin", .{}));
}

test "fuzz packet handlers" {
    const Context = struct {
        root: []const u8,
        io: std.Io,
        fn testOne(ctx: @This(), smith: *testing.Smith) anyerror!void {
            const allocator = testing.allocator;
            var raw: [512]u8 = undefined;
            const n = smith.sliceWithHash(&raw, 0x5f70_0001);
            const input = raw[0..n];

            var mock: EicarTestScanner = .{};
            var session = Session.initWithIo(allocator, ctx.io, ctx.root, mock.interface());
            defer session.deinit();
            session.negotiated = true;

            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);

            // 1. Feed raw bytes through framing parser + session dispatcher.
            var slice = input;
            while (slice.len > 0) {
                const maybe_pkt = protocol.parse(slice) catch break;
                const pkt = maybe_pkt orelse break;
                out.clearRetainingCapacity();
                try session.handlePacket(pkt, &out);
                slice = slice[pkt.consumed..];
            }

            // 2. Also treat the fuzzed buffer directly as a body for OPEN/WRITE/CLOSE/RENAME.
            if (input.len >= 1) {
                const pkt_types = [_]protocol.PacketType{ .open, .write, .close, .read, .stat, .realpath, .rename, .remove, .mkdir, .rmdir };
                const pt = pkt_types[input[0] % pkt_types.len];
                out.clearRetainingCapacity();
                try session.handlePacket(.{ .type = pt, .body = input[1..], .consumed = input.len }, &out);
            }
        }
    };

    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_path = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(root_path);

    try testing.fuzz(Context{ .root = root_path, .io = io }, Context.testOne, .{
        .corpus = &.{
            "\x00\x00\x00\x05\x01\x00\x00\x00\x03",
            "\x03\x00\x00\x00\x01\x00\x00\x00\x0d../etc/passwd\x00\x00\x00\x0a\x00\x00\x00\x00",
            "\x06\x00\x00\x00\x02\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04test",
            "\x04\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x01",
            "\x03\x00\x00\x00\x04\x00\x00\x00\x12.zig-sftp-stage.1\x00\x00\x00\x0a\x00\x00\x00\x00",
        },
    });
}
