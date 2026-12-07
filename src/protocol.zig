//! SFTP wire protocol: packet framing, types, and encoding.
//!
//! Implements version 3 of the SSH File Transfer Protocol
//! (draft-ietf-secsh-filexfer-02), which is what OpenSSH speaks and therefore
//! what interoperability means in practice. Later drafts exist and are not
//! widely deployed; a server that negotiates 3 talks to everything.
//!
//! Everything here is transport-agnostic on purpose. SFTP normally runs as an
//! SSH subsystem, but the protocol itself is just length-prefixed packets over
//! a reliable byte stream, so keeping the codec free of any SSH types lets it
//! be tested directly and reused over a pipe, a socket, or a test buffer.
//!
//! Integers are big-endian and strings are a u32 length followed by bytes with
//! no terminator, per RFC 4251.

const std = @import("std");
const mem = std.mem;

/// The protocol version this implementation negotiates.
pub const version: u32 = 3;

/// A packet's length prefix counts the type byte and payload, not itself.
pub const length_prefix_len = 4;

/// Refuse absurd packets rather than attempting to allocate for them: the
/// length arrives from the network before anything has been validated, so an
/// unbounded value is an invitation to exhaust memory.
pub const max_packet_len: u32 = 256 * 1024;

pub const PacketType = enum(u8) {
    init = 1,
    version = 2,
    open = 3,
    close = 4,
    read = 5,
    write = 6,
    lstat = 7,
    fstat = 8,
    setstat = 9,
    fsetstat = 10,
    opendir = 11,
    readdir = 12,
    remove = 13,
    mkdir = 14,
    rmdir = 15,
    realpath = 16,
    stat = 17,
    rename = 18,
    readlink = 19,
    symlink = 20,
    status = 101,
    handle = 102,
    data = 103,
    name = 104,
    attrs = 105,
    extended = 200,
    extended_reply = 201,
    _,
};

/// Status codes as defined by the draft. `ok` is a success reply, not an error.
pub const Status = enum(u32) {
    ok = 0,
    eof = 1,
    no_such_file = 2,
    permission_denied = 3,
    failure = 4,
    bad_message = 5,
    no_connection = 6,
    connection_lost = 7,
    op_unsupported = 8,
    _,

    /// A human-readable message, since the draft requires one alongside the
    /// code and clients surface it directly to users.
    pub fn message(self: Status) []const u8 {
        return switch (self) {
            .ok => "Success",
            .eof => "End of file",
            .no_such_file => "No such file",
            .permission_denied => "Permission denied",
            .failure => "Failure",
            .bad_message => "Bad message",
            .no_connection => "No connection",
            .connection_lost => "Connection lost",
            .op_unsupported => "Operation unsupported",
            _ => "Unknown status",
        };
    }
};

/// Flags for `open`. Read/write are a bitmask, not an enum, because a client
/// may ask for both.
pub const OpenFlags = struct {
    pub const read: u32 = 0x0000_0001;
    pub const write: u32 = 0x0000_0002;
    pub const append: u32 = 0x0000_0004;
    pub const creat: u32 = 0x0000_0008;
    pub const trunc: u32 = 0x0000_0010;
    pub const excl: u32 = 0x0000_0020;
};

/// Which fields of `Attributes` are actually present on the wire.
pub const AttrFlags = struct {
    pub const size: u32 = 0x0000_0001;
    pub const uidgid: u32 = 0x0000_0002;
    pub const permissions: u32 = 0x0000_0004;
    pub const acmodtime: u32 = 0x0000_0008;
    pub const extended: u32 = 0x8000_0000;
};

/// File attributes. Every field is optional because the flags word decides
/// which are transmitted; a zero is not the same as absent.
pub const Attributes = struct {
    size: ?u64 = null,
    uid: ?u32 = null,
    gid: ?u32 = null,
    permissions: ?u32 = null,
    atime: ?u32 = null,
    mtime: ?u32 = null,

    pub fn flags(self: Attributes) u32 {
        var f: u32 = 0;
        if (self.size != null) f |= AttrFlags.size;
        if (self.uid != null and self.gid != null) f |= AttrFlags.uidgid;
        if (self.permissions != null) f |= AttrFlags.permissions;
        if (self.atime != null and self.mtime != null) f |= AttrFlags.acmodtime;
        return f;
    }

    /// Bytes this encodes to, so a caller can size a packet before writing.
    pub fn encodedLen(self: Attributes) usize {
        var n: usize = 4;
        const f = self.flags();
        if (f & AttrFlags.size != 0) n += 8;
        if (f & AttrFlags.uidgid != 0) n += 8;
        if (f & AttrFlags.permissions != 0) n += 4;
        if (f & AttrFlags.acmodtime != 0) n += 8;
        return n;
    }
};

pub const DecodeError = error{
    /// The buffer ended before the field did.
    Truncated,
    /// A length field describes more data than the protocol permits.
    TooLarge,
};

/// Reads protocol primitives from a packet payload.
///
/// Every read is bounds-checked against the remaining buffer. A malformed or
/// hostile packet must produce an error, never a slice pointing past the end.
pub const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn init(buf: []const u8) Reader {
        return .{ .buf = buf };
    }

    pub fn remaining(self: Reader) usize {
        return self.buf.len - self.pos;
    }

    pub fn byte(self: *Reader) DecodeError!u8 {
        if (self.remaining() < 1) return error.Truncated;
        defer self.pos += 1;
        return self.buf[self.pos];
    }

    pub fn u32be(self: *Reader) DecodeError!u32 {
        if (self.remaining() < 4) return error.Truncated;
        defer self.pos += 4;
        return mem.readInt(u32, self.buf[self.pos..][0..4], .big);
    }

    pub fn u64be(self: *Reader) DecodeError!u64 {
        if (self.remaining() < 8) return error.Truncated;
        defer self.pos += 8;
        return mem.readInt(u64, self.buf[self.pos..][0..8], .big);
    }

    /// A length-prefixed string. The result borrows from the packet buffer, so
    /// it is only valid while that buffer is.
    pub fn string(self: *Reader) DecodeError![]const u8 {
        const len = try self.u32be();
        if (len > max_packet_len) return error.TooLarge;
        if (self.remaining() < len) return error.Truncated;
        defer self.pos += len;
        return self.buf[self.pos..][0..len];
    }

    pub fn attributes(self: *Reader) DecodeError!Attributes {
        const f = try self.u32be();
        var attrs: Attributes = .{};
        if (f & AttrFlags.size != 0) attrs.size = try self.u64be();
        if (f & AttrFlags.uidgid != 0) {
            attrs.uid = try self.u32be();
            attrs.gid = try self.u32be();
        }
        if (f & AttrFlags.permissions != 0) attrs.permissions = try self.u32be();
        if (f & AttrFlags.acmodtime != 0) {
            attrs.atime = try self.u32be();
            attrs.mtime = try self.u32be();
        }
        // Extended pairs are skipped rather than rejected: an unknown extension
        // is not a protocol violation, and refusing the packet would break
        // interoperability with clients that send them routinely.
        if (f & AttrFlags.extended != 0) {
            const count = try self.u32be();
            var i: u32 = 0;
            while (i < count) : (i += 1) {
                _ = try self.string();
                _ = try self.string();
            }
        }
        return attrs;
    }
};

/// Builds a packet into a caller-owned growable buffer.
pub const Writer = struct {
    list: *std.ArrayList(u8),
    allocator: mem.Allocator,

    pub fn init(allocator: mem.Allocator, list: *std.ArrayList(u8)) Writer {
        return .{ .list = list, .allocator = allocator };
    }

    pub fn byte(self: *Writer, v: u8) !void {
        try self.list.append(self.allocator, v);
    }

    pub fn u32be(self: *Writer, v: u32) !void {
        var b: [4]u8 = undefined;
        mem.writeInt(u32, &b, v, .big);
        try self.list.appendSlice(self.allocator, &b);
    }

    pub fn u64be(self: *Writer, v: u64) !void {
        var b: [8]u8 = undefined;
        mem.writeInt(u64, &b, v, .big);
        try self.list.appendSlice(self.allocator, &b);
    }

    pub fn string(self: *Writer, s: []const u8) !void {
        try self.u32be(@intCast(s.len));
        try self.list.appendSlice(self.allocator, s);
    }

    pub fn attributes(self: *Writer, attrs: Attributes) !void {
        const f = attrs.flags();
        try self.u32be(f);
        if (f & AttrFlags.size != 0) try self.u64be(attrs.size.?);
        if (f & AttrFlags.uidgid != 0) {
            try self.u32be(attrs.uid.?);
            try self.u32be(attrs.gid.?);
        }
        if (f & AttrFlags.permissions != 0) try self.u32be(attrs.permissions.?);
        if (f & AttrFlags.acmodtime != 0) {
            try self.u32be(attrs.atime.?);
            try self.u32be(attrs.mtime.?);
        }
    }
};

/// Frame a payload as a complete packet: length, type, then body.
///
/// The length counts the type byte, which is the detail most reimplementations
/// get wrong - and getting it wrong desynchronises the stream permanently
/// rather than failing one request.
pub fn frame(allocator: mem.Allocator, out: *std.ArrayList(u8), packet_type: PacketType, body: []const u8) !void {
    var w = Writer.init(allocator, out);
    try w.u32be(@intCast(1 + body.len));
    try w.byte(@backingInt(packet_type));
    try out.appendSlice(allocator, body);
}

pub const Packet = struct {
    type: PacketType,
    /// Borrows from the buffer it was parsed out of.
    body: []const u8,
    /// Total bytes consumed, so a caller can advance its stream buffer.
    consumed: usize,
};

/// Parse one packet from the front of `buf`.
///
/// Returns null when the buffer holds less than a whole packet, which is the
/// normal case on a stream and must be distinguishable from an error - a
/// caller that treats "need more bytes" as a failure drops valid traffic.
pub fn parse(buf: []const u8) DecodeError!?Packet {
    if (buf.len < length_prefix_len) return null;
    const len = mem.readInt(u32, buf[0..4], .big);
    if (len == 0) return error.Truncated;
    if (len > max_packet_len) return error.TooLarge;
    if (buf.len < length_prefix_len + len) return null;

    return .{
        .type = @fromBackingInt(@intCast(buf[length_prefix_len])),
        .body = buf[length_prefix_len + 1 ..][0 .. len - 1],
        .consumed = length_prefix_len + len,
    };
}

/// Encode a status reply, the most common response and the only one a server
/// can always produce.
pub fn writeStatus(allocator: mem.Allocator, out: *std.ArrayList(u8), request_id: u32, status: Status) !void {
    try writeStatusWithMessage(allocator, out, request_id, status, status.message());
}

/// Encode a status reply carrying an explicit diagnostic message.
pub fn writeStatusWithMessage(
    allocator: mem.Allocator,
    out: *std.ArrayList(u8),
    request_id: u32,
    status: Status,
    msg: []const u8,
) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);

    var w = Writer.init(allocator, &body);
    try w.u32be(request_id);
    try w.u32be(@backingInt(status));
    try w.string(msg);
    try w.string("en"); // RFC 3066 language tag, required by the draft.

    try frame(allocator, out, .status, body.items);
}

pub fn writeVersion(allocator: mem.Allocator, out: *std.ArrayList(u8), negotiated: u32) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);

    var w = Writer.init(allocator, &body);
    try w.u32be(negotiated);
    try frame(allocator, out, .version, body.items);
}

pub fn writeHandle(allocator: mem.Allocator, out: *std.ArrayList(u8), request_id: u32, handle: []const u8) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);

    var w = Writer.init(allocator, &body);
    try w.u32be(request_id);
    try w.string(handle);
    try frame(allocator, out, .handle, body.items);
}

pub fn writeData(allocator: mem.Allocator, out: *std.ArrayList(u8), request_id: u32, data: []const u8) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);

    var w = Writer.init(allocator, &body);
    try w.u32be(request_id);
    try w.string(data);
    try frame(allocator, out, .data, body.items);
}

pub fn writeAttrs(allocator: mem.Allocator, out: *std.ArrayList(u8), request_id: u32, attrs: Attributes) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);

    var w = Writer.init(allocator, &body);
    try w.u32be(request_id);
    try w.attributes(attrs);
    try frame(allocator, out, .attrs, body.items);
}

pub const NameEntry = struct {
    filename: []const u8,
    longname: []const u8,
    attrs: Attributes = .{},
};

pub fn writeNames(allocator: mem.Allocator, out: *std.ArrayList(u8), request_id: u32, entries: []const NameEntry) !void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);

    var w = Writer.init(allocator, &body);
    try w.u32be(request_id);
    try w.u32be(@intCast(entries.len));
    for (entries) |entry| {
        try w.string(entry.filename);
        try w.string(entry.longname);
        try w.attributes(entry.attrs);
    }
    try frame(allocator, out, .name, body.items);
}

test "frame length counts the type byte" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    try frame(allocator, &out, .data, "abc");

    // 1 type byte + 3 payload = 4.
    try testing.expectEqual(@as(u32, 4), mem.readInt(u32, out.items[0..4], .big));
    try testing.expectEqual(@as(usize, 8), out.items.len);
}

test "parse round-trips a framed packet" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try frame(allocator, &out, .handle, "xyz");

    const pkt = (try parse(out.items)).?;
    try testing.expectEqual(PacketType.handle, pkt.type);
    try testing.expectEqualStrings("xyz", pkt.body);
    try testing.expectEqual(out.items.len, pkt.consumed);
}

test "parse reports need-more-bytes as null, not an error" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try frame(allocator, &out, .data, "hello world");

    // Every prefix short of the whole packet is incomplete, never invalid.
    var i: usize = 0;
    while (i < out.items.len) : (i += 1) {
        try testing.expectEqual(@as(?Packet, null), try parse(out.items[0..i]));
    }
    try testing.expect((try parse(out.items)) != null);
}

test "parse refuses an oversized length instead of allocating for it" {
    const testing = std.testing;
    var buf: [8]u8 = undefined;
    mem.writeInt(u32, buf[0..4], max_packet_len + 1, .big);
    try testing.expectError(error.TooLarge, parse(&buf));
}

test "parse rejects a zero-length packet" {
    // Length must cover at least the type byte; zero would make body length
    // underflow.
    const testing = std.testing;
    var buf: [8]u8 = @splat(0);
    try testing.expectError(error.Truncated, parse(&buf));
}

test "reader bounds-checks every primitive" {
    const testing = std.testing;

    var r = Reader.init(&[_]u8{ 0, 0 });
    try testing.expectError(error.Truncated, r.u32be());

    var r2 = Reader.init(&[_]u8{ 0, 0, 0, 0 });
    try testing.expectError(error.Truncated, r2.u64be());

    // A string whose declared length runs past the buffer.
    var r3 = Reader.init(&[_]u8{ 0, 0, 0, 9, 'a' });
    try testing.expectError(error.Truncated, r3.string());
}

test "string round-trips including empty" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var w = Writer.init(allocator, &out);
    try w.string("/home/chris");
    try w.string("");

    var r = Reader.init(out.items);
    try testing.expectEqualStrings("/home/chris", try r.string());
    try testing.expectEqualStrings("", try r.string());
    try testing.expectEqual(@as(usize, 0), r.remaining());
}

test "attributes round-trip only the fields that are set" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    const attrs = Attributes{ .size = 4096, .permissions = 0o644 };
    var w = Writer.init(allocator, &out);
    try w.attributes(attrs);

    try testing.expectEqual(attrs.encodedLen(), out.items.len);

    var r = Reader.init(out.items);
    const decoded = try r.attributes();
    try testing.expectEqual(@as(?u64, 4096), decoded.size);
    try testing.expectEqual(@as(?u32, 0o644), decoded.permissions);
    // Absent stays absent rather than defaulting to zero.
    try testing.expectEqual(@as(?u32, null), decoded.uid);
    try testing.expectEqual(@as(?u32, null), decoded.mtime);
}

test "uid and gid travel together" {
    // The wire format has one flag for the pair, so a half-set pair must not
    // claim the flag and then write a single value.
    const testing = std.testing;
    const half = Attributes{ .uid = 1000 };
    try testing.expectEqual(@as(u32, 0), half.flags() & AttrFlags.uidgid);
}

test "attributes skip unknown extended pairs" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var w = Writer.init(allocator, &out);
    try w.u32be(AttrFlags.size | AttrFlags.extended);
    try w.u64be(17);
    try w.u32be(1);
    try w.string("acl@openssh.com");
    try w.string("ignored");

    var r = Reader.init(out.items);
    const decoded = try r.attributes();
    try testing.expectEqual(@as(?u64, 17), decoded.size);
    try testing.expectEqual(@as(usize, 0), r.remaining());
}

test "status replies carry a message and language tag" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try writeStatus(allocator, &out, 42, .no_such_file);

    const pkt = (try parse(out.items)).?;
    try testing.expectEqual(PacketType.status, pkt.type);

    var r = Reader.init(pkt.body);
    try testing.expectEqual(@as(u32, 42), try r.u32be());
    try testing.expectEqual(@as(u32, 2), try r.u32be());
    try testing.expectEqualStrings("No such file", try r.string());
    try testing.expectEqualStrings("en", try r.string());
}

test "unknown packet types decode rather than crash" {
    // The enum is non-exhaustive on purpose: a peer sending something newer
    // should get op_unsupported, not take the server down.
    const testing = std.testing;
    const allocator = testing.allocator;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try frame(allocator, &out, @fromBackingInt(@intCast(250)), "");

    const pkt = (try parse(out.items)).?;
    try testing.expectEqual(@as(u8, 250), @backingInt(pkt.type));
}
