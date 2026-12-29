# USnPw

## What This Is

USnPw is a local-only, no-telemetry generator for passwords, secrets and platform-aware usernames that are hard to link to each other. Today it is a Python command-line tool. This milestone turns it into a CLI and a desktop GUI for Windows, macOS and Linux, sharing one core.

## Core Value

Every credential it emits is unpredictable, and no username reveals that USnPw made it.

## Requirements

### Validated

<!-- Inferred from the existing code; all exercised by the current test suite. -->

- ✓ Passwords and tokens drawn without bias from the OS CSPRNG — existing
- ✓ Username generation for 15 platform profiles — existing
- ✓ No network access, telemetry or state files — existing

### Active

See REQUIREMENTS.md.

### Out of Scope

- Network features of any kind (sync, breach lookups, update checks) — breaks the local-only promise
- HTTP API server and container — removed in `7f6287c`; agent support uses stdio and needs neither
- A custom cipher, KDF or file format — reviewed implementations of published formats only
- Full password manager (browse, autofill, sync) — a different product with a much larger attack surface

## Context

- The verdict on the existing code is in `codebase/CONCERNS.md`.
- A tkinter GUI (1,162 lines) and encrypted export existed and were deleted in `7f6287c` (2026-02-22). The export was Windows-only (DPAPI, tied to one user account), so it cannot be revived for a cross-platform product. The GUI's safety behaviours (clipboard timeout, masking, panic clear) are worth carrying over as requirements.
- `THREAT_MODEL.md` puts a GUI out of scope and `CONTRIBUTING.md` says to avoid dependencies. A GUI and authenticated encryption need both rules changed. Phase 2 does that explicitly.

## Constraints

- **License**: GPL-3.0-only — every dependency must be compatible
- **Security**: no network code in any shipped binary
- **Dependencies**: small, pinned and audited in CI — supply chain is a stated threat
- **Platforms**: Windows, macOS and Linux — the point of the milestone

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Fix the Python defects before any port | The port is tested against Python; porting a defect would lock it in | ✓ Good |
| Remove the username stream tag | It marks every username; the in-memory set already prevents duplicates | ✓ Good |
| Port the core to Rust | One core for CLI and GUI, wipeable buffers, small native binaries | Approved by owner 2026-12-27 |
| Slint for the GUI | GPL-3.0 option, no webview, secrets never enter a JavaScript heap | Approved by owner 2026-12-27; packaging and screen-reader spike in Phase 5 |
| Agents get secrets delivered elsewhere, not returned (proposed) | Anything returned to a model can persist in transcripts and logs | — Pending, owner to decide before Phase 3 |
| `age` file format for encrypted export (proposed) | Published format that other tools can open; nothing home-made | — Pending |
| No Apple or Windows certificates; GPG signature and checksums instead | Apple ($99 a year) and most Windows routes tie a legal identity to a privacy tool; Windows warns until reputation builds even when signed. Cost: both systems warn on first open, so Phase 6 success criterion 3 is dropped | Decided by owner 2026-12-29 |
| Match Crockford's published definition in `crock32` and `crock32check` (new core) | Padding on the right makes other tools read a different number, although the check symbol still validates for the text as printed | Approved by owner 2026-12-29; implemented in the Rust core, Python output unchanged; note the output change in the next release notes |

---
*Last updated: 2026-12-29 after the signing and Crockford Base32 decisions*
