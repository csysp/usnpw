# Roadmap: USnPw

## Overview

Fix the defects in the Python tool so it is a trustworthy reference, move generation into one shared core, rebuild the CLI on it, add encrypted export, add the desktop app, then ship signed builds for all three systems. Phase 1 is worth doing whichever language follows. The owner approved the Rust port and Slint on 2026-12-27.

## Phases

- [x] **Phase 1: Fix the reference** - Repair the verified defects in the Python tool
- [x] **Phase 2: Shared core** - One generation library, checked against the Python reference
- [x] **Phase 3: Command line and agents** - The CLI on the new core, AI tool use, and new generation features
- [x] **Phase 4: Encrypted export** - Passphrase-encrypted files that work on every system
- [x] **Phase 5: Desktop app** - A GUI on the same core
- [x] **Phase 6: Signed releases** - CLI and GUI packages for all three systems
- [ ] **Phase 7: More downloads (0.2.1)** - Intel Macs, Windows on ARM, and direct links

## Phase Details

### Phase 1: Fix the reference
**Goal**: The existing Python tool does what its documentation says
**Depends on**: Nothing (first phase)
**Requirements**: [FIX-01, FIX-02, FIX-03, FIX-04, FIX-05, FIX-06, FIX-07, FIX-08]
**Success Criteria** (what must be TRUE):
  1. Single usernames contain a lone-character segment no more often than the untagged schemes do (about 5%, down from 100%)
  2. `usnpw --format bip39` prints a valid mnemonic from source and from a packaged binary
  3. A symlinked wordlist, a two-million-character password and a one-byte hash are refused, refused and warned about
  4. CI builds and smoke-tests binaries on Windows, macOS and Linux
  5. No username is cut mid-word
**Plans**: 4 plans

Plans:
- [x] 01-01: Remove the username stream tag
- [x] 01-02: Repair password and BIP39 handling
- [x] 01-03: Package the wordlist and restore three-system CI
- [x] 01-04: Stop cutting usernames off mid-word

### Phase 2: Shared core
**Goal**: One tested library generates everything
**Depends on**: Phase 1
**Requirements**: [CORE-01, CORE-02, CORE-03, CORE-04, CORE-05]
**Success Criteria** (what must be TRUE):
  1. Encoder and BIP39 outputs match the Python reference and published vectors byte for byte
  2. Statistical tests show uniform selection and no username fingerprint above the reference rate
  3. The threat model and contribution rules state the new GUI scope and dependency policy
**Plans**: 1 plan

Plans:
- [x] 02-01: Port the core to Rust and hold it to the reference

### Phase 3: Command line and agents
**Goal**: People and AI agents can both drive the new CLI, without breaking existing use
**Depends on**: Phase 2
**Requirements**: [CLI-01, CLI-02, CLI-03, CLI-04, AGT-01, AGT-02, AGT-03, AGT-04, AGT-05, GEN-01, GEN-02, GEN-03, GEN-04]
**Success Criteria** (what must be TRUE):
  1. Every command in the README and docs runs on the new CLI
  2. User can get passphrases, class-guaranteed passwords and platform pairs
  3. User can copy a secret without it appearing in the terminal
  4. An agent can generate a username and password for a platform, and the password is absent from the full session transcript
**Plans**: 3 plans

Plans:
- [x] 03-01: Generation options
- [x] 03-02: The Rust command
- [x] 03-03: Agent server

### Phase 4: Encrypted export
**Goal**: Results can leave the tool without touching disk in plaintext
**Depends on**: Phase 3
**Requirements**: [ENC-01, ENC-02, ENC-03, ENC-04]
**Success Criteria** (what must be TRUE):
  1. A file exported on one system opens on another, and with a separate `age` tool
  2. Tampered, truncated and wrong-passphrase files all fail with no plaintext output
**Plans**: 1 plan

Plans:
- [x] 04-01: Encryption crate and commands

### Phase 5: Desktop app
**Goal**: The full feature set is usable without a terminal
**Depends on**: Phase 4
**Requirements**: [GUI-01, GUI-02, GUI-03, GUI-04]
**Success Criteria** (what must be TRUE):
  1. User can generate, reveal, copy and export on Windows, macOS and Linux
  2. The clipboard clears on time, including when the app closes first
  3. Every control is reachable by keyboard and announced by a screen reader
**Plans**: 2 plans

Plans:
- [x] 05-01: Shared clipboard and helper process
- [x] 05-02: The desktop app
**UI hint**: yes

### Phase 6: Signed releases
**Goal**: Users can install and verify both programs on all three systems
**Depends on**: Phase 5
**Requirements**: [REL-01, REL-02, REL-03, REL-04]
**Success Criteria** (what must be TRUE):
  1. A tag produces installable CLI and GUI packages for every listed system
  2. A user can verify a download against a key fingerprint obtained elsewhere
  3. The setup page explains the warning that Windows and macOS show on first open, and how to get past it (no paid certificates: owner decision 2026-12-29)
**Plans**: 1 plan

Plans:
- [x] 06-01: Packages, signing and dependency checks

### Phase 7: More downloads (0.2.1)
**Goal**: Everyone finds a ready-made download for their system
**Depends on**: Phase 6
**Requirements**: [REL-06, REL-07, REL-08, REL-09]
**Success Criteria** (what must be TRUE):
  1. One Mac download starts on Apple and Intel processors
  2. Windows on ARM has an installer of its own
  3. The README leads to the right file in one click
  4. A release needs no more than two Apple chip Mac jobs
**Plans**: 4 plans

Plans:
- [ ] 07-01: Quicker releases that need fewer Macs
- [ ] 07-02: Intel Macs and Windows on ARM
- [ ] 07-03: Downloads that are easy to find
- [ ] 07-04: Release 0.2.1

## Progress

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Fix the reference | 4/4 | Complete | 2026-12-27 |
| 2. Shared core | 1/1 | Complete | 2026-12-27 |
| 3. Command line and agents | 3/3 | Complete | 2026-12-27 |
| 4. Encrypted export | 1/1 | Complete | 2026-12-27 |
| 5. Desktop app | 2/2 | Complete | 2026-12-27 |
| 6. Signed releases | 1/1 | Complete | 2026-12-29 |
| 7. More downloads (0.2.1) | 0/4 | Not started | - |
