//! zig-sftp: an SFTP (SSH File Transfer Protocol) server library and CLI.
//!
//! The protocol codec and the session logic are separate from any transport,
//! so the same code serves an SSH subsystem, a socket, or a test buffer.

pub const protocol = @import("protocol.zig");
pub const server = @import("server.zig");

pub const Session = server.Session;
pub const Handle = server.Handle;
pub const Status = protocol.Status;
pub const Attributes = protocol.Attributes;
pub const PacketType = protocol.PacketType;
pub const version = protocol.version;

pub const resolveWithin = server.resolveWithin;
pub const isWithin = server.isWithin;
pub const statusForError = server.statusForError;
pub const negotiateVersion = server.negotiateVersion;

test {
    @import("std").testing.refAllDecls(@This());
    _ = protocol;
    _ = server;
}
