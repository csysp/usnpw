# Threat model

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
- The Rust command, `crates/usnpw-cli`, including its AI agent server
- Encrypted export files, `crates/usnpw-export`
- The desktop app, `crates/usnpw-app`, and the clipboard code it shares with the command, `crates/usnpw-clipboard`

Out of scope:

- HTTP API server
- container deployment

## Security objectives

1. Generate unpredictable secrets from OS CSPRNG.
2. Generate usernames with anti-pattern checks and per-run uniqueness controls.
3. Minimize recoverable local artifacts by default.
4. Fail closed on invalid inputs and unsupported secure-state pathways.
5. Avoid dependency and network attack surface (Python: standard library only. Rust: few, pinned dependencies. Both: no telemetry, no background calls).
6. Keep generated values in process memory only. The Rust core wipes the buffers it owns when they are dropped. The Python tool cannot wipe strings, and neither can reach copies made by a terminal, the clipboard, or the CPU stack.

## Assets

- Generated password outputs.
- Generated username outputs.

## Trust boundaries

1. **Host boundary:** If host is compromised (malware, keylogger, memory scraper), outputs can be exposed.
2. **Operator boundary:** Unsafe CLI options can reduce privacy posture (for example `--allow-token-reuse`).
3. **Artifact boundary:** Terminal history, clipboard use, and manual file exports can leak sensitive data.
4. **Agent boundary:** An AI agent is not trusted. Its requests may be written by a web page or document it has read, and its transcript may be stored or sent to a model provider.

## Primary threats

1. **Input abuse:** malformed or extreme inputs trying to trigger undefined behavior.
2. **Predictability drift:** repetitive username structures at high volume.
3. **Local artifact leakage:** accidental retention in shell/history/memory
4. **Dependency expansion:** additional third-party packages increasing supply-chain risk.
5. **Transcript retention:** a password returned to an agent would be stored wherever its conversation is stored.
6. **Prompt injection:** text the agent reads could make it reveal a password, choose a weak one, or flood the user with requests.
7. **Stolen export file:** whoever has a copy can guess passphrases offline, without limit, or change the file.

## Mitigations

1. Strict request validation with explicit errors.
2. **Hardened username defaults:** token blocking on, no-leading-digit on, anti-repeat tuning enabled.
3. **In-memory-only username uniqueness:** each run keeps a set of the usernames it has emitted and rejects repeats. Nothing is written to disk, so separate runs do not know about each other. Usernames carry no counter or tag. An earlier design added one, which made every username recognizable as USnPw output. If no unique candidate is found within the attempt budget, generation fails with an error.
4. Statically bounded generation attempts and deterministic fail messages.
5. **Release verification:** signed checksums, a published key fingerprint that the release workflow enforces, a record of where each file was built, and bills of materials. CI rejects dependencies with known vulnerabilities, unexpected licenses or network code, apart from exceptions explained in `deny.toml`.
6. **Agent server:** passwords are never placed in a reply, an error or a log. The person who starts the server chooses the clipboard or a private folder, and no request can change that. Unknown inputs are refused, secrets below 75 bits are refused, and calls are limited in size and rate. It opens no network socket.
7. **Clipboard copy:** the entry asks clipboard history and cloud sync to skip it, and is cleared after a delay, on Ctrl+C, and when the agent server closes. Text copied later is left alone.
8. **Encrypted export:** files use the published `age` format through its maintained library. Each passphrase guess costs 256 MiB of memory, passphrases under 12 characters are refused, and a generated one has 110 bits. Changed or shortened files are rejected before any contents are printed. Plaintext is never written to disk, existing files are never replaced, and on Unix only the owner can read the file.
9. **Desktop app:** a secret is not passed to the window until the user shows it. A second process holds the clipboard and clears it when the app ends for any reason. One action clears the results, the clipboard and every field, and work already running cannot bring results back.

## Residual risks

1. Compromised endpoint can still exfiltrate generated data.
2. Human operational mistakes (copy/paste, screen capture, shell logs) remain possible.
3. Very large runs may require `--allow-token-reuse`, which reduces uniqueness quality.
4. An agent with its own access to the clipboard or files, such as a shell tool, can read a delivered password.
5. While a password is on the clipboard, any program running as the user can read it. Clipboard managers may ignore the request to skip it, and the `usnpw` command cannot clear it on Windows or macOS if it is killed outright.
6. Files written by the agent server stay until the user deletes them. On Windows they take the folder's permissions, so choose a folder that other accounts cannot read.
7. A long passphrase can still be a guessable one. Only its length is checked.
8. An export reveals its approximate size, and its name and dates. Deleting one does not reliably erase it from an SSD or a backup.
9. On Windows an export takes its folder's permissions, so another account may be able to copy the encrypted file.
10. The window toolkit cannot wipe text. A secret shown in the desktop app, or a passphrase typed into it, may stay in memory until the app closes.
11. The desktop app does not block screenshots or screen sharing.

## Quantum computers

**Encrypted exports use a passphrase and no public-key cryptography**, so there is nothing in them for Shor's algorithm to break. A file is as strong as its passphrase. Grover's algorithm needs fewer guesses in theory, but gives no practical gain at the default strengths.

**The signatures on our releases are classical (RSA).** A future large quantum computer could forge them, and also the records of where a file was built and the signatures in the git history.

**The build records use a 256-bit elliptic curve (P-256), and some commits are signed with another (Ed25519).** Since December 2026 there are official warnings, without details, that some cryptography in use is weaker than believed. Rely on the GPG signature of a release, and treat its build record as an addition.

Outside this project's control:

- how a website stores and transmits your password
- what a secret is used for: a wallet can be broken through its own keys, without guessing its mnemonic
- GitHub, Sigstore, crates.io and TLS
- the random source of the operating system
- passphrases that people choose

Learn more: [Architecture](docs/ARCHITECTURE.md), [AI agents](docs/AI_AGENTS.md), [Encrypted export](docs/ENCRYPTED_EXPORT.md), [Post-quantum review](docs/research/POST_QUANTUM.md)
