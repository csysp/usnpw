# Contributing

## Scope
Keep contributions minimal and auditable. Preserve hardened defaults and OPSEC posture.

USnPw is moving from Python to Rust. The Python tool under `usnpw/` stays standard-library only and serves as the reference. New features go into the Rust crates under `crates/`.

## Dependencies
Encryption, hashing and window toolkits must come from maintained, published implementations, never from our own code. Each new Rust dependency needs a stated reason, a license compatible with GPL-3.0-only, and a committed `Cargo.lock`. Nothing that opens a network connection is accepted.

## Development Workflow
1. Create a focused branch.
2. Implement a small, reviewable change.
3. Run `py .\tools\release.py preflight`.
4. For Rust changes, run `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`.
5. If Python generation behaviour changes, run `python tools/gen_vectors.py` and commit the result.
6. Add or update tests for behavioral changes.
7. Open a PR that includes the problem statement, approach and tradeoffs, and validation evidence.

## Coding Standards
No telemetry or hidden network behavior. No silent security or privacy failures. Keep `usnpw/core/*` and `usnpw-core` reusable and keep front ends thin. Error messages should be explicit and actionable.

## Security-Sensitive Changes
Changes to uniqueness logic, release artifact verification, or output handling must document threat-model rationale, failure behavior, and migration or compatibility notes when relevant.
