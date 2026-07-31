//! SFTP request handling: session state, path confinement, and dispatch.
//!
//! The session owns the handle table and the root it is confined to. Transport
//! is the caller's problem - feed it bytes, take its replies - so the same
//! session logic serves an SSH subsystem, a unix socket, or a test buffer.

const std = @import("std");
const mem = std.mem;
const protocol = @import("protocol.zig");

pub const Status = protocol.Status;
pub const Attributes = protocol.Attributes;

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
};

pub const PathError = error{
    /// The path escapes the session root, or tries to.
    Escapes,
    /// A path that is empty or otherwise unusable.
    Invalid,
};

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

/// One client session: the handle table plus the root it cannot leave.
pub const Session = struct {
    allocator: mem.Allocator,
    root: []const u8,
    handles: std.AutoHashMapUnmanaged(u32, Handle) = .empty,
    next_handle: u32 = 1,
    /// Set once the client's init has been answered; requests before that are
    /// a protocol violation.
    negotiated: bool = false,

    pub fn init(allocator: mem.Allocator, root: []const u8) Session {
        return .{ .allocator = allocator, .root = root };
    }

    pub fn deinit(self: *Session) void {
        var it = self.handles.valueIterator();
        while (it.next()) |h| self.allocator.free(h.path);
        self.handles.deinit(self.allocator);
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
            self.allocator.free(kv.value.path);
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
};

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
    // Clients say "/" to mean the top of what they were given, not the host's
    // filesystem root.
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
    // The bug a naive startsWith check ships with: /srv/data-evil is not under
    // /srv/data, but its name begins with it.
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

test "handles are issued, found, and closed" {
    const allocator = testing.allocator;
    var s = Session.init(allocator, "/srv/data");
    defer s.deinit();

    const id = try s.addHandle(try allocator.dupe(u8, "/srv/data/a.txt"), .file);
    try testing.expectEqual(@as(usize, 1), s.openCount());
    try testing.expectEqualStrings("/srv/data/a.txt", s.getHandle(id).?.path);

    try testing.expect(s.closeHandle(id));
    try testing.expectEqual(@as(usize, 0), s.openCount());
    // A second close is a client mistake, not a crash.
    try testing.expect(!s.closeHandle(id));
    try testing.expectEqual(@as(?*Handle, null), s.getHandle(id));
}

test "handle ids are not reused after close" {
    // Reusing an id lets a stale handle from one operation address a different
    // file opened later.
    const allocator = testing.allocator;
    var s = Session.init(allocator, "/srv/data");
    defer s.deinit();

    const first = try s.addHandle(try allocator.dupe(u8, "/srv/data/a"), .file);
    _ = s.closeHandle(first);
    const second = try s.addHandle(try allocator.dupe(u8, "/srv/data/b"), .file);

    try testing.expect(first != second);
}

test "session frees the paths of handles left open" {
    // deinit runs with the testing allocator, which fails the test on a leak.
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
