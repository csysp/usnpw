# Threat Model

Last updated: 2026-12-27

This threat model covers the reduced USnPw scope: local, offline, single-user CLI credential generation.

## Scope
- CLI entrypoints:
  - `usnpw/__main__.py`
  - `usnpw/cli/usnpw_cli.py`
  - `usnpw/cli/pwgen_cli.py`
  - `usnpw/cli/opsec_username_cli.py`
- Core modules under `usnpw/core/*`

- The Rust core, `crates/usnpw-core`, which will replace the modules above

Planned, and to be modelled here before each ships:
- Desktop app: clipboard, screen capture, and copies held by the window toolkit
- AI agent tool server over stdio: prompt injection, and secrets retained in transcripts
- Encrypted export: passphrase strength and file handling

Out of scope:
- HTTP API server
- container deployment

## Security Objectives
1. Generate unpredictable secrets from OS CSPRNG.
2. Generate usernames with anti-pattern checks and per-run uniqueness controls.
3. Minimize recoverable local artifacts by default.
4. Fail closed on invalid inputs and unsupported secure-state pathways.
5. Avoid dependency and network attack surface (Python: standard library only. Rust: few, pinned dependencies.
   Both: no telemetry, no background calls).
6. Keep generated values in process memory only. The Rust core wipes the buffers it
   owns when they are dropped. The Python tool cannot wipe strings, and neither can reach copies made by a terminal,
   the clipboard, or the CPU stack.

## Assets
- Generated password outputs.
- Generated username outputs.

## Trust Boundaries
1. Host boundary:
   If host is compromised (malware, keylogger, memory scraper), outputs can be exposed.
2. Operator boundary:
   Unsafe CLI options can reduce privacy posture (for example `--allow-token-reuse`).
3. Artifact boundary:
   Terminal history, clipboard use, and manual file exports can leak sensitive data.

## Primary Threats
1. Input abuse:
   malformed or extreme inputs trying to trigger undefined behavior.
2. Predictability drift:
   repetitive username structures at high volume.
3. Local artifact leakage:
   accidental retention in shell/history/memory
4. Dependency expansion:
   additional third-party packages increasing supply-chain risk.

## Mitigations
1. Strict request validation with explicit errors.
2. Hardened username defaults:
   token blocking on, no-leading-digit on, anti-repeat tuning enabled.
3. In-memory-only username uniqueness:
   each run keeps a set of the usernames it has emitted and rejects repeats. Nothing is written to disk,
   so separate runs do not know about each other.
   Usernames carry no counter or tag. An earlier design added one, which made every username recognizable
   as USnPw output. If no unique candidate is found within the attempt budget, generation fails with an error.
4. Statically bounded generation attempts and deterministic fail messages.
5. Release verification:
   checksums and optional signed checksum sidecars.

## Residual Risks
1. Compromised endpoint can still exfiltrate generated data.
2. Human operational mistakes (copy/paste, screen capture, shell logs) remain possible.
3. Very large runs may require `--allow-token-reuse`, which reduces uniqueness quality.
