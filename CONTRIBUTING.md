# Contributing

Keep contributions minimal and auditable. Preserve hardened defaults and OPSEC posture.

## Scope

USnPw is moving from Python to Rust.

- The Python tool under `usnpw/` stays standard-library only and serves as the reference.
- New features go into the Rust crates under `crates/`.

Learn more: [Architecture](docs/ARCHITECTURE.md)

## Dependencies

Encryption, hashing and window toolkits must come from maintained, published implementations, never from our own code.

Each new Rust dependency needs:

- a stated reason
- a license compatible with GPL-3.0-only
- a committed `Cargo.lock`

> **Note:** nothing that opens a network connection is accepted.

Dependabot opens weekly pull requests that update the crates and GitHub Actions, and a weekly run of `cargo deny` reports new advisories; a person reviews and merges every update. The tools that the workflows install at a fixed version, such as `cargo-deny`, are updated by hand.

## Development workflow

1. Create a focused branch.
2. Implement a small, reviewable change.
3. Run the preflight checks:

   ```powershell
   py .\tools\release.py preflight
   ```

4. For Rust changes, run:

   ```bash
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

   On Linux the desktop app needs the fontconfig development files, such as `libfontconfig-dev`.

5. If Python generation behaviour changes, run this and commit the result:

   ```bash
   python tools/gen_vectors.py
   ```

6. Add or update tests for behavioral changes.
7. Open a PR that includes the problem statement, approach and tradeoffs, and validation evidence.

## Coding standards

- No telemetry or hidden network behavior.
- No silent security or privacy failures.
- Keep `usnpw/core/*` and `usnpw-core` reusable and keep front ends thin.
- Error messages should be explicit and actionable.

## Security-sensitive changes

Changes to uniqueness logic, release artifact verification, or output handling must document:

- threat-model rationale
- failure behavior
- migration or compatibility notes when relevant

Learn more: [Threat model](THREAT_MODEL.md)
