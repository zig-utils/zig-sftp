//! zig-sftp: an SFTP (SSH File Transfer Protocol) server library and CLI.
//!
//! The protocol codec and the session logic are separate from any transport,
//! so the same code serves an SSH subsystem, a socket, or a test buffer.

pub const protocol = @import("protocol.zig");
pub const scanner = @import("scanner.zig");
pub const server = @import("server.zig");

pub const Session = server.Session;
pub const Handle = server.Handle;
pub const Scanner = scanner.Scanner;
pub const ScanVerdict = scanner.Verdict;
pub const ZavScanner = scanner.ZavScanner;
pub const has_zav = scanner.has_zav;
pub const Status = protocol.Status;
pub const Attributes = protocol.Attributes;
pub const PacketType = protocol.PacketType;
pub const version = protocol.version;

pub const resolveWithin = server.resolveWithin;
pub const isWithin = server.isWithin;
pub const isStagedName = server.isStagedName;
pub const statusForError = server.statusForError;
pub const negotiateVersion = server.negotiateVersion;

test {
    @import("std").testing.refAllDecls(@This());
    _ = protocol;
    _ = scanner;
    _ = server;
}
