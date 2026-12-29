# Requirements: USnPw

**Defined:** 2026-12-27
**Core Value:** Every credential it emits is unpredictable, and no username reveals that USnPw made it.

## v1 Requirements

### Correctness of the existing tool

- [x] **FIX-01**: Usernames carry no segment or layout that only USnPw's tagging step produces
- [x] **FIX-02**: `--format bip39` works from source and from packaged binaries with no manual file placement
- [x] **FIX-03**: The wordlist loader rejects symlinks, as its documentation claims
- [x] **FIX-04**: Oversized length and byte requests are refused before generation starts
- [x] **FIX-05**: `--group` applies to passwords instead of being silently ignored
- [x] **FIX-06**: The user is warned on stderr when settings give a weak secret, including a hash of too few random bytes
- [ ] **FIX-07**: CI builds and smoke-tests the CLI on Windows, macOS and Linux
- [x] **FIX-08**: Usernames are never cut mid-word and do not cluster at the maximum length

### Core

- [x] **CORE-01**: One library provides all generation to both CLI and GUI
- [x] **CORE-02**: Deterministic encoders match the Python reference on shared test vectors
- [x] **CORE-03**: Random selection is unbiased, checked by statistical tests with an injected RNG
- [x] **CORE-04**: Secret buffers owned by the core are wiped when dropped
- [x] **CORE-05**: Reported strength is the generator's entropy, separate from any pattern score

### Command line

- [x] **CLI-01**: Existing commands and flags keep working, or fail with a message naming the replacement
- [x] **CLI-02**: Every command offers versioned JSON output with a documented schema
- [x] **CLI-03**: User can copy a result to the clipboard with a timed clear, without printing it
- [x] **CLI-04**: User can print the version and generate shell completions

### AI agents

- [x] **AGT-01**: An agent can call usnpw through a Model Context Protocol server that uses stdio only and opens no socket
- [x] **AGT-02**: Tools have typed inputs, schema-valid results and stable error codes
- [x] **AGT-03**: Under default settings a generated secret never reaches the agent's transcript, stdout or stderr; no tool argument can change that
- [x] **AGT-04**: Count and size limits per call hold whatever the agent asks for
- [x] **AGT-05**: The threat model covers prompt injection and transcript retention

### Generation features

- [x] **GEN-01**: User can require at least one character from each chosen class, without biasing the result
- [x] **GEN-02**: User can generate word-based passphrases with stated entropy
- [x] **GEN-03**: User can generate a username and password together for a named platform
- [x] **GEN-04**: User can exclude look-alike characters

### Encryption

- [x] **ENC-01**: User can export results to a passphrase-encrypted `age` file on any platform
- [x] **ENC-02**: The exported file opens with an independent `age` implementation
- [x] **ENC-03**: Wrong passphrase, truncation and tampering all fail without emitting plaintext
- [x] **ENC-04**: Exports are written atomically and readable only by the owner

### Desktop app

- [x] **GUI-01**: User can do everything the CLI generates from a desktop window on all three systems
- [x] **GUI-02**: Results are masked until revealed, and the clipboard clears on a timer
- [x] **GUI-03**: One action clears results, clipboard and form fields
- [x] **GUI-04**: The app is usable by keyboard and by screen reader

### Release

- [x] **REL-01**: Tagged releases ship CLI and GUI for Windows x64, macOS arm64, and Linux x64 and arm64
- [x] **REL-02**: Artifacts have checksums, signatures, build provenance and an SBOM
- [x] **REL-03**: CI fails on vulnerable, unlicensed or unexpected dependencies, and actions are pinned by commit
- [x] **REL-04**: The signing key's fingerprint is published somewhere other than the release itself
- [ ] **REL-06**: A release does not wait for jobs that it does not need
- [ ] **REL-07**: Macs with an Intel processor have a ready-made download
- [ ] **REL-08**: Windows on ARM has a ready-made download
- [ ] **REL-09**: The README links straight to the latest file for each system

## v2 Requirements

- **PLAT-01**: Mobile apps
- **GEN-05**: Password check against an offline breach list supplied by the user
- **REL-05**: Package-manager distribution (winget, Homebrew, Flathub)

## Out of Scope

| Feature | Reason |
|---------|--------|
| Any network request | Breaks the local-only promise |
| Custom cipher, KDF or file format | Unreviewable; `age` covers the need |
| Password manager vault | A different product with a much larger attack surface |
| "Post-quantum" labelling | Random secrets of 256 bits and symmetric encryption need no new algorithm |

## Traceability

| Requirement | Phase | Status |
|-------------|-------|--------|
| FIX-01 | Phase 1 | Complete |
| FIX-02 | Phase 1 | Complete |
| FIX-03 | Phase 1 | Complete |
| FIX-04 | Phase 1 | Complete |
| FIX-05 | Phase 1 | Complete |
| FIX-06 | Phase 1 | Complete |
| FIX-07 | Phase 1 | In Progress |
| FIX-08 | Phase 1 | Complete |
| CORE-01 | Phase 2 | Complete |
| CORE-02 | Phase 2 | Complete |
| CORE-03 | Phase 2 | Complete |
| CORE-04 | Phase 2 | Complete |
| CORE-05 | Phase 2 | Complete |
| CLI-01 | Phase 3 | Complete |
| CLI-02 | Phase 3 | Complete |
| CLI-03 | Phase 3 | Complete |
| CLI-04 | Phase 3 | Complete |
| AGT-01 | Phase 3 | Complete |
| AGT-02 | Phase 3 | Complete |
| AGT-03 | Phase 3 | Complete |
| AGT-04 | Phase 3 | Complete |
| AGT-05 | Phase 3 | Complete |
| GEN-01 | Phase 3 | Complete |
| GEN-02 | Phase 3 | Complete |
| GEN-03 | Phase 3 | Complete |
| GEN-04 | Phase 3 | Complete |
| ENC-01 | Phase 4 | Complete |
| ENC-02 | Phase 4 | Complete |
| ENC-03 | Phase 4 | Complete |
| ENC-04 | Phase 4 | Complete |
| GUI-01 | Phase 5 | Complete |
| GUI-02 | Phase 5 | Complete |
| GUI-03 | Phase 5 | Complete |
| GUI-04 | Phase 5 | Complete |
| REL-01 | Phase 6 | Complete |
| REL-02 | Phase 6 | Complete |
| REL-03 | Phase 6 | Complete |
| REL-04 | Phase 6 | Complete |
| REL-06 | Phase 7 | Pending |
| REL-07 | Phase 7 | Pending |
| REL-08 | Phase 7 | Pending |
| REL-09 | Phase 7 | Pending |

**Coverage:**
- v1 requirements: 42 total
- Mapped to phases: 42
- Unmapped: 0

---
*Requirements defined: 2026-12-27*
*Last updated: 2026-12-27 after adding agent support*
