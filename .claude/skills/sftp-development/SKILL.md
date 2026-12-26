---
name: sftp-development
description: Develop zig-sftp — SFTP v3 (OpenSSH-compatible draft-ietf-secsh-filexfer-02) server library and CLI in Zig with staged upload scanning via optional zig-anti-virus (-Dscan=true). Use when editing src/protocol.zig, src/server.zig, src/scanner.zig, tests/sftp_integration.zig, or building cross-platform static binaries.
---

# zig-sftp development

`zig-sftp` (exported module `sftp`, Zig `0.17.0-dev.1857+3c46da14d` in
`build.zig.zon`) implements SFTP version 3 (`draft-ietf-secsh-filexfer-02`) for
OpenSSH interoperability, with optional in-process anti-malware scanning on
upload close.

## 1. Source map

- Public exports: [`src/root.zig`](../../../src/root.zig) (`protocol`, `scanner`, `server`, `Session`, `Handle`, `Scanner`, `ScanVerdict`)
- Wire protocol & server: [`src/protocol.zig`](../../../src/protocol.zig), [`src/server.zig`](../../../src/server.zig)
- Staged upload AV scanner hook: [`src/scanner.zig`](../../../src/scanner.zig) (links `zig-anti-virus` / `zav` when built with `-Dscan=true`)
- Integration tests: [`tests/sftp_integration.zig`](../../../tests/sftp_integration.zig)

## 2. Security invariants

- **Staged atomic uploads on `CLOSE`:** When `-Dscan=true` is enabled, uploaded
  bytes stay staged and are scanned in-process by `zav` on `SSH_FXP_CLOSE`
  before becoming visible at the destination path; infected files must be
  rejected and cleaned up.
- **Path traversal & packet-length bounds:** Strictly enforce root jail
  canonicalization and packet length caps in `src/protocol.zig` and
  `src/server.zig`.
- **Static cross-platform release builds:** Keep `zig build cross` green
  (including Linux `aarch64` for Raspberry Pi).

## 3. Commands

```bash
zig build test --summary all           # unit, fuzz, and SFTP integration tests
zig build test -Dscan=true --summary all
zig build run -- --help
zig build cross                        # release binaries for all distributed targets
```

## 4. Commit conventions

- Push small conventional commits directly to `origin/main` as the human author,
  with no `Co-Authored-By` trailers.
