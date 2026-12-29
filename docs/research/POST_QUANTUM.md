# Post-quantum review

Research and plan, not a promise. Written on 2026-12-27 against commit `12c0fd6`. **Updated on 2026-12-29** against commit `5c76225`, after a fourth round of research; see [what changed](#update-of-2026-12-29). Where the update and the older text differ, the update holds. The owner decides what gets built.

## Summary

**Verdict today: the secrets hold up, the release signatures do not, and "post-quantum secure" is not a claim the project can make.**

| Question | Answer |
|---|---|
| Can a quantum computer open an export file? | Not through its cryptography. Exports use a passphrase and no public key, so Shor's algorithm has nothing to attack. The `age` project says that such files "are already post-quantum and require no action" [S1]. The passphrase is the limit, as it is today. |
| Can it guess generated secrets faster? | In theory with fewer guesses, in practice with no useful gain at these strengths. The defaults do not need to change because of quantum computers. |
| Is anything exposed to "record now, decrypt later"? | No. USnPw sends nothing, and the only encrypted thing it makes is the export file. |
| What breaks? | **Release signatures.** The GPG key is RSA-4096. The build records, git signatures, GitHub and TLS are classical too. Whoever has a large quantum computer could sign a fake release. This is a future risk to future downloads, not to anything recorded today. |
| Is the existing claim justified? | No. `usnpw/cli/pwgen_cli.py:29` offers 512 bits "for post-quantum margin". 256 bits already exceed any need. |

**What to do**, in this order:

1. Remove the "post-quantum margin" wording. One line.
2. Say in the documentation what is and is not affected, and pin the export format with a test.
3. Give generated export passphrases 10 words, not 7. Optional: it closes no quantum gap, but it lets the project state a recognised strength, and `age` itself does the same.
4. Sign `SHA256SUMS` a second time with SLH-DSA, a hash-based signature standardised as FIPS 205, using a key that is **not** kept on GitHub. Minisign 2 can do this since December 2026.
5. Wait for Sigstore, GnuPG and GitHub. Their parts cannot be fixed from here.

No new crate, no change of file format and no network code is needed.

> **Note on timing:** a `v0.2.0` tag exists and its release run was queued when this was written. That release will carry the RSA signature only. See [decision 1](#decisions-for-the-owner).

## Update of 2026-12-29

**The secrets and export files are still sound. The second release signature has become more urgent, and the build records are now the weakest signature, not the GPG key.**

### An advisory that the first three rounds missed

On 2 December 2026 the NSA told operators of national security systems to move to post-quantum cryptography immediately. AI companies had disclosed discoveries "that impact the security of some cryptographic systems currently in use" [S19].

| | |
|---|---|
| **Established** | The advisory lists EdDSA, and elliptic curves other than P-384 and P-521, among the algorithms to look for. It accepts RSA with 3,072 bits or P-384 as a base for roots [S19]. Chrome intends to stop trusting P-256 keys of certificate authorities on 15 March 2027 [S19]. A joint statement of US agencies sees no "immediate and widespread threat" [S19]. |
| **Interpretation** | Valsorda reads this as: 256-bit curves (P-256, Ed25519) "are likely broken or significantly weaker than we thought", by a *classical* attack [S19]. Others disagree: a former NSA director for cybersecurity said that elliptic curves remain solid [S20]. |
| **Unknown** | No agency or company has named the algorithm, and no attack has been published. |

This is not only a question for a future quantum computer, so "broken by Shor" is no longer the whole answer for these signatures:

| Signature | Algorithm, checked on v0.2.0 | Now |
|---|---|---|
| `SHA256SUMS.asc` | RSA-4096 | not among the algorithms the advisory lists; still breakable by Shor |
| Build record (C4) | the workflow's certificate holds an **ECDSA P-256** key | **in doubt**, and breakable by Shor |
| Agent commits (C5) | SSH with **Ed25519**, all 41 found | **in doubt**, and breakable by Shor |
| Release tags | none of the version tags is signed | nothing to break, and nothing to check |

**For users:** the GPG signature is the check to rely on. The build record is a useful addition, not a replacement.

**Not affected:** passwords, passphrases, tokens, hashes and export files. They contain no elliptic curves. `age` brings `p256` and `x25519-dalek` along, but USnPw does not use them.

### Other news

- **RSA estimates fell again.** Finding 3 cites fewer than a million qubits for RSA-2048. Two preprints from 2026 go lower: under 100,000 [S21], and about 23,000 "cat qubits" in 3.14 days [S22]. Both assume hardware that does not exist, and neither abstract gives a figure for RSA-4096. This argues for having the second key in place early.
- **A quantum attack on lattices** was published on 30 November 2026. According to Valsorda it is "completely theoretical" [S19]. Lattices are the basis of ML-DSA. SLH-DSA, recommended here, does not use them.
- **GnuPG** plans post-quantum signatures for "early Summer 2027" [S23]. Finding 4 gave no date.
- **Sigstore** plans to move the keys that anchor its trust from P-256 to P-384 in the week of 15 March 2027 [S24]. That does not by itself change the P-256 key in our build records.
- **Minisign 2** came out early because of the advisory. Its author would have liked more time to choose the algorithm, but calls SLH-DSA "a conservative hash-based scheme" [S25]. No audit was found.
- **Debian** carries Minisign 0.12, and 0.11 in its older release [S26]. Neither can check the new signatures, so Debian users would need a download or `rsign2`.
- **NIST** has said that a faster timeline than the one in finding 3 will follow [S20]. The log below had rejected this for lack of confirmation. A second source now supports it, but NIST's own text was not read.

### What this changes

| | Before | Now |
|---|---|---|
| Second signature (pull request 4) | worth doing; waiting until July 2027 costs little | **do it next.** It is the only signature here that rests on neither RSA nor elliptic curves |
| Its algorithm | SLH-DSA with Minisign 2 | the same, with stronger reasons. **Do not** make an Ed25519 key for the sake of older Minisign versions |
| The GPG key | replace it when possible | keep RSA-4096. **Do not** move to an Ed25519 or P-256 key |
| Documentation | names a future quantum computer as the only risk | one more statement, below |
| Next review | July 2027 | **mid-March 2027**, then July |

### Where the plan stands

| Step | State |
|---|---|
| 1. Preset description | done, [#7](https://github.com/csysp/usnpw/pull/7) |
| 2. Documentation and format test | done, [#9](https://github.com/csysp/usnpw/pull/9) |
| 3. Ten words for exports | done, [#10](https://github.com/csysp/usnpw/pull/10); not in v0.2.0 |
| 3a. Wording on elliptic curves (new) | done, together with this update |
| 4. Second signature | open; needs the owner's key |

**Step 3a.** In `docs/RELEASE_SIGNING.md` and the "Quantum computers" section of `THREAT_MODEL.md`, say in substance:

> The build records are signed with a 256-bit elliptic curve (P-256). Since December 2026 there are official warnings, without details, that some cryptography in use is weaker than believed. Rely on the GPG signature, and treat the build record as an addition.

*Accept when:* both pages say this, neither says that P-256 is broken, and no other text recommends the build record alone. *Effort:* under an hour.

## Terms

- **Shor's algorithm** breaks RSA and elliptic curves completely, once a large enough quantum computer exists. Longer keys do not help much.
- **Grover's algorithm** searches *N* possibilities in about √*N* steps. The steps must run one after the other.
- **Category 1** is NIST's lowest post-quantum strength: as hard to break as AES-128. Category 5 matches AES-256.

## Inventory

*Used* means that USnPw's own code or release process relies on it. Every item was checked in the code.

### In the programs

| # | What | Algorithm and parameters | Protects, and for how long | Attacker | Class |
|---|---|---|---|---|---|
| A1 | Random source, `random.rs:14-19`, `password_engine.py:24` | the operating system's generator; no fallback | every secret, for as long as it is used | someone who can predict the system's generator | Unaffected by Shor. Its internal strength is up to the system |
| A2 | Unbiased choice, `random.rs:56-67` | rejection sampling | the stated entropy | – | Unaffected: no computational assumption |
| A3 | Passwords, `password.rs:287` | 20 of 85 characters, 128 bits | accounts, for years | offline guessing after a website leak | Weakened by Grover in theory; no practical gain |
| A4 | Passphrases, `password.rs:16-17` | 7 of 2,048 words, 77 bits | accounts, for years | as A3 | As A3. The classical attack is the limit |
| A5 | Tokens and `--max-entropy` | 256 bits by default, 512 with the preset | API keys and similar | as A3 | As A3; far beyond reach |
| A6 | Mnemonics, `bip39.rs` | 128, 192 or 256 bits | wallets, for decades | guessing | As A3. **The wallet's own keys are a separate matter**, see [limits](#outside-the-projects-control) |
| A7 | UUIDs | 122 bits | identifiers | guessing | As A3 |
| A8 | Hashed tokens, `password.rs:56-65` | SHA-2, SHA-3, BLAKE2, 256 or 512 bits | only the look of the result | preimage search | Weakened by Grover in theory. Adds no strength, and the code says so |
| A9 | Checksums in Base58Check and BIP39 | SHA-256, shortened | typing errors | none | Unaffected: not a security feature |
| A10 | Weak-secret limit, `password.rs:13-14` | 75 bits; agents are refused below it, `mcp.rs:192` | users from guessable settings | guessing | As A4 |
| A11 | Usernames | random words, no secrecy intended | privacy | correlation | Unaffected |

### In export files

| # | What | Algorithm and parameters | Protects, and for how long | Attacker | Class |
|---|---|---|---|---|---|
| B1 | Passphrase to key, `usnpw-export/src/lib.rs:16,66` | scrypt, N = 2^18, r = 8, p = 1, 16-byte salt | the contents, for as long as a copy exists | whoever has a copy, offline, without limit | Weakened by Grover in theory; see [finding 2](#2-export-files) |
| B2 | Chosen passphrase, `lib.rs:12` | at least 12 characters, strength unknown | as B1 | as B1 | **The weakest part, already today** |
| B3 | Generated passphrase, `export.rs:65`, app `main.rs:283` | 77 bits | as B1 | as B1 | As B1 |
| B4 | File key | 128 random bits | the contents | key search | Weakened by Grover in theory; Category 1 level |
| B5 | Encryption and integrity | ChaCha20-Poly1305, HKDF and HMAC with SHA-256 | contents and header | key search, forgery | As B4 |

### In the build, the releases and the supply chain

| # | What | Algorithm and parameters | Protects, and for how long | Attacker | Class |
|---|---|---|---|---|---|
| C1 | `SHA256SUMS`, `release-artifacts.yml` | SHA-256 | downloads, while the release is offered | collisions, second preimages | Weakened in theory; Category 2 or better |
| C2 | `SHA256SUMS.asc`, `packaging/sign.sh` | **RSA-4096**, made 2026-02-15, no expiry | the origin of a release, while it is offered | whoever can swap a download | **Broken by Shor** |
| C3 | The key's fingerprint, `release-key-fingerprint.txt` | OpenPGP version 4, so SHA-1 | the match between key and documentation | a second key with the same fingerprint | Weakened in theory only. It also cannot help once C2 is broken: the real private key can be computed |
| C4 | Build records, `actions/attest` | Sigstore's public service, classical signatures | where a file was built | as C2 | **Broken by Shor**; P-256, [in doubt today](#update-of-2026-12-29) |
| C5 | Commits and tags | GitHub merges: RSA. Agent commits: SSH with Ed25519 | history | whoever can write to the repository | **Broken by Shor**; Ed25519 [in doubt today](#update-of-2026-12-29) |
| C6 | Git objects, and actions pinned by commit | SHA-1 | that the pinned code is the reviewed code | collisions, a classical problem | Weakened in theory; no Shor |
| C7 | Crates, `Cargo.lock` | SHA-256 for each of the 650 published packages | that a build uses the reviewed code | second preimages | Unaffected in practice |
| C8 | Downloads of crates, tools, actions and Rust | TLS | the first download of anything not pinned | someone on the network path | **Broken by Shor** where certificates are classical. The contents are public, so recording them gains nothing |
| C9 | The signing key, stored as a GitHub secret | GitHub's own protection | C2 | whoever takes over the account or a workflow | Not a quantum question, but the larger risk today |

Windows and macOS builds have no code signature, as `docs/RELEASE_SIGNING.md` says.

### Compiled in or locked, but not used

`x25519-dalek`, `curve25519-dalek`, `p256`, `p384`, `p521`, `hpke`, `x-wing` and `ml-kem` all arrive through `age` (`cargo tree -i`). USnPw calls only `age::scrypt`, and `Cargo.toml` turns off `age`'s default features, which excludes its classical public-key encryption. In an unstripped Linux build of the command, no symbol of `ml_kem`, `x_wing`, `hpke`, `p256`, `p384`, `p521` or `x25519` remained.

So `ml-kem` in the lockfile does not make USnPw post-quantum, and `p384` there does not make it vulnerable.

## Findings

Confidence is *high* if a primary source or the code settles it, *medium* if it rests on a new source or on an estimate, and *low* if only secondary sources were found. Sources are listed [at the end](#sources).

### 1. Grover does not halve the strength in practice

**Confidence: high for the principle, medium for the numbers.**

- Grover's steps must run in series. With *k* machines the time falls only by √*k* (Zalka [S2]).
- NIST answers the question "should we double the key length for AES now?" with: "it is quite likely that Grover's algorithm will provide little or no advantage in attacking AES, and AES 128 will remain secure for decades to come" [S3].
- NIST's transition report places every approved symmetric primitive with at least 128 bits of classical strength in Category 1 or above [S4].
- Amy and others put a SHA-256 preimage attack at about 2^166 logical-qubit-cycles, where counting queries alone suggests 2^128 [S5].
- A preprint from December 2026 models password guessing against a single, fast SHA-256. Its most favourable quantum design overtakes *one* graphics card only at 59.5 bits, after seven months and with 5 billion physical qubits, and overtakes 1,000 cards at about 79 bits. It concludes that the quadratic reduction "alone does not justify increasing password-length requirements solely to address quantum attacks" [S6].

Applied to a website that stores a 77-bit passphrase with one fast hash, using that paper's speeds: 1,000 graphics cards need about 110 years on average, and one quantum computer of its fastest design about 250 years. Neither is close, and the classical attack is the nearer one. Adding cards helps in proportion; adding quantum computers does not.

**Result:** keep the 75-bit limit and the default lengths. Nobody should be told to choose longer passwords *because of quantum computers*.

### 2. Export files

**Confidence: high that no public key is involved, medium for the cost estimate.**

- The header holds a single `scrypt` entry. The `age` specification requires it to stand alone, so nobody can add a weaker public-key entry beside it [S7].
- The `age` project states that passphrase files are already post-quantum [S1]. The crate marks them with the label `postquantum` (`age` 0.13.0, `src/native/scrypt.rs`), and `age-inspect` 1.4.0 said "This file uses post-quantum encryption" about a file made by this repository's `usnpw`.
- One guess takes 2^23 Salsa20/8 calls that depend on each other (RFC 7914 [S8]) and took 0.6 seconds and 260 MiB here.

**Estimate for 77 bits.** Grover needs about 2^38 rounds, each running scrypt forwards and backwards: 2^62 dependent Salsa20/8 calls. At one microsecond per call, which is the time of a *single* error-correction cycle in published designs and so far too generous, that takes about 160,000 years. Finishing in ten years would take some 300 million such machines. Each would also have to hold scrypt's memory in quantum form, or recompute it at a further cost in time.

This is our own lower-bound reasoning. No published quantum circuit covers the whole of scrypt; the preprint calls that "an open problem" [S6].

**Measured against Category 1.** NIST equates Category 1 with about 2^143 classical gates [S9]. With roughly 2^14.6 gates per Salsa20/8 call (our count):

| Words | Bits | Classical gates to search all | Reaches 2^143 |
|---|---|---|---|
| 7 (today) | 77 | about 2^115 | no |
| 9 | 99 | about 2^137 | no |
| **10** | 110 | about 2^148 | **yes** |

So 7 words are safe in practice, but cannot be called "as strong as AES-128". Ten can. It is also what the `age` command uses when it makes a passphrase itself (`cmd/age/age.go`, version 1.4.0).

The file key has 128 bits, so no passphrase lifts an export above Category 1. "256-bit encryption" would be a misleading description.

### 3. Release signatures

**Confidence: high.**

- The published key is RSA-4096 (`gpg --list-packets` on `usnpw-release-publickey.asc` from v0.1.2; its fingerprint matches the repository).
- Gidney estimates that RSA-2048 falls in under a week to fewer than a million noisy qubits; in 2019 the estimate was 20 million [S10]. RSA-4096 costs more, but not decisively.
- NIST's final report of October 2026 deprecates RSA, ECDSA and EdDSA signatures **at every size** after 2030 and disallows them after 2035 [S4]. BSI recommends classical signatures alone only until the end of 2035 [S11]. These rules bind governments, not USnPw, but they show the direction. Sigstore cites targets of 2029 in industry [S12].
- Signatures are not a "record now" problem. NIST: an authentication system "remains secure as long as the cryptographic algorithms and keys used to perform the authentication are secure when the authentication is performed" [S4]. There is time, but the key must reach users *before* it is needed.

### 4. Which signature could be added

**Confidence: high for what each tool supports, medium for the maturity of Minisign 2.**

| Candidate | State on 2026-12-27 | Verdict |
|---|---|---|
| **GnuPG** | 2.5.24 offers post-quantum *encryption* only. It reserves numbers for ML-DSA signatures, but nothing uses them (source code, `common/openpgpdefs.h`) [S13] | not possible yet |
| **OpenPGP with Sequoia** (`sq` 1.4 and later) | implements RFC 9980. Its signatures need version 6 keys [S14], so the current key cannot be extended and `gpg` cannot check the result | few users could verify it |
| **Sigstore and GitHub build records** | ML-DSA is marked experimental and "not yet fully functional" [S15]. A production service is "targeted for mid-2027" [S12] | wait; it should arrive without work here |
| **OpenSSH** 10.6 | signs with ML-DSA-44 and Ed25519 combined, since October 2026 [S16] | promising later, as `ssh-keygen` is widely installed; too new on users' systems |
| **OpenSSL** 3.5 and later | supports SLH-DSA [S17] | not on Windows or macOS by default; awkward commands |
| **Minisign 2** | SLH-DSA-SHA2-128s by default since December 2026. Downloads for Windows, macOS and Linux [S18]; Homebrew has 2.0.1. ISC licence | **best fit** |

**Tried here** with throwaway keys: `rsign2` 0.7.0 (Rust) and `aead.dev/minisign` 0.4.0 (Go) each accepted the other's signature of a `SHA256SUMS` file, and the Go tool rejected a changed one. The public key is one line of 56 characters. The signature file is 10.6 KB. Signing took 0.2 seconds.

**Why hash-based:** its security rests only on the hash function. BSI therefore accepts such signatures even without a classical partner [S11].

**Against it**, and still true:

- Minisign 2 is three weeks old. No independent audit was found. Keeping the GPG signature beside it covers this for everyone who checks both, because a fake must then beat both. Someone who checks only one has only that one.
- Versions up to 0.12, which many Linux distributions may still carry, cannot check these signatures.
- It uses the Category 1 set. NIST approves that [S4], but BSI recommends only Categories 3 and 5 for SLH-DSA [S11], and secondary sources say that CNSA 2.0 does not include SLH-DSA at all. USnPw could not claim conformity with either.
- Users get `minisign` itself over classical TLS. Those who install it early gain the most.

### 5. The key's location matters more than its algorithm

**Confidence: high.** `docs/RELEASE_SIGNING.md` already says that whoever can change the workflows can sign with the GPG key. A second key in the same place would protect against a quantum computer and nothing else. A second key **kept by the owner, off GitHub**, protects against a stolen account today as well. The process already fits: a person downloads, checks and publishes each draft.

### 6. The "post-quantum margin" text

**Confidence: high.** 512 bits are harmless, but no guidance asks for them, and the wording implies that the 256-bit default falls short. The Rust command has the same preset and describes it neutrally: "512 random bits as base64url" (`crates/usnpw-cli/src/args.rs:124`). `.planning/REQUIREMENTS.md:83` already rules out post-quantum labelling. This line contradicts it.

## Options

Effort: S is under a day, M is a few days.

### Entropy defaults, the weak-secret limit and advice

| | Nothing | Small: correct the wording | Full: longer defaults, limit at 128 bits |
|---|---|---|---|
| Gain | none | honesty | no practical quantum gain |
| Compatibility | – | – | agents asking for 7 words would be refused; warnings on sensible settings |
| Effort, dependencies | – | S, none | M, none |
| Risk | an unsupported claim stays | none | longer secrets that people write down or avoid |

**Recommended: small.** Basis: findings 1 and 6.

### Export passphrases and scrypt cost

| | Nothing | Small: 10 generated words | Raise scrypt to 2^19 or 2^20 | Post-quantum recipients |
|---|---|---|---|---|
| Gain | – | 33 bits; reaches Category 1 | 1 or 2 bits | **none**: there is no public key to replace |
| Old files | open | open | open | open |
| Standard `age` tool | works | works | works | needs version 1.3 or later |
| Effort, dependencies | – | S, none | S, none | M, none |
| Risk | the project cannot name a recognised strength | three more words to copy | 512 MiB or 1 GiB for every use | users must keep a key file, and losing it loses the data |

**Recommended: 10 generated words, scrypt unchanged, no recipients.** One more word adds as much as eleven doublings of the scrypt cost. For passphrases that people choose, the honest measure is the advice in place: leave the field blank.

Replacing scrypt with Argon2id, which BSI prefers [S11], would mean leaving the `age` format. That contradicts the project's rules.

### Release signing

| | Nothing | Small: second signature by the owner, offline | Medium: second signature in the workflow | Full: replace GPG |
|---|---|---|---|---|
| Quantum gain | none | yes, for users who check it | the same | the same |
| Gain today | none | **a stolen GitHub account cannot sign** | none | none |
| Existing users | – | GPG steps unchanged | GPG steps unchanged | every user must change |
| Effort, dependencies | – | S; a tool on the owner's computer | S; a pinned tool in the workflow and one more secret | M |
| Risk | no trusted key in place when it is needed | the owner must keep and back up a key, and not forget the step | a false sense of independence | rests on a three-week-old release alone |

**Recommended: small.** Basis: findings 4 and 5.

### Documentation

| | Nothing | Small: a short, exact section | Full: advertise "post-quantum secure" |
|---|---|---|---|
| Gain | – | users learn what holds and what does not | attention |
| Risk | users guess | must be kept current | **false**: releases, build records, git and TLS are classical |

**Recommended: small.**

## Definition and checklist

There is no accepted standard for calling a password tool "post-quantum secure". NIST's categories describe algorithms, not products. This review proposes a definition that can be tested:

> A release of USnPw is **quantum-ready** when no secret it makes or stores depends on public-key cryptography, every default reaches its stated strength, its origin can be checked with a standardised post-quantum signature, and its documentation names what remains classical.

| # | Check | How to test | On 2026-12-29 |
|---|---|---|---|
| 1 | An export has exactly one recipient entry, `scrypt` with cost 18 | unit test in `usnpw-export` | yes, since #9 |
| 2 | Symmetric keys and hashes used for security have at least 128 bits | this inventory, reviewed when `age` changes version | yes |
| 3 | Secrets come only from the system's generator, and a failure is an error | existing tests, `random.rs` and `password.rs` | yes |
| 4 | Hashing never raises the stated strength | existing test `hashing_does_not_add_entropy` | yes |
| 5 | Default secrets have at least 75 bits, and generated export passphrases at least 110 | unit tests | yes, since #10; v0.2.0 still makes 77 |
| 6 | `SHA256SUMS` has a valid SLH-DSA signature, checked with two independent programs | before each release is published | **no** |
| 7 | That key was never stored on GitHub, and its public half is in the repository and in at least one place outside GitHub | the owner confirms | **no** |
| 8 | The documentation lists what is still classical | review | yes, since step 3a |
| 9 | No text claims more than this | read every result of `grep -ri quantum` | yes, since #7 |

### Wording

**True today:**

> Encrypted exports use a passphrase and no public-key cryptography, so there is nothing in them for Shor's algorithm to break. A file is as strong as its passphrase.

> The signatures on our releases are classical (RSA). A future large quantum computer could forge them.

**True only after pull request 4 and the first release that uses it** (X stands for that version):

> From version X, the checksums are also signed with SLH-DSA (FIPS 205), a post-quantum signature. The build records, git history, GitHub and the download itself still rely on classical cryptography.

**Not defensible:** "post-quantum secure", "quantum-proof", "quantum-safe passwords", "256-bit encryption" for exports, or conformity with CNSA 2.0 or BSI TR-02102.

### Outside the project's control

- **How websites store passwords.** A site that stores them badly loses them to ordinary computers.
- **What a secret is used for.** A 256-bit mnemonic is out of reach, but a wallet that signs with elliptic curves can be broken by Shor without guessing it.
- **The login itself.** A password travels through TLS, and recorded TLS sessions without post-quantum key exchange could be read later.
- **GitHub, Sigstore, crates.io, Rust's downloads and TLS certificates.**
- **The operating system's random generator.**
- **Passphrases that people choose.**

## Plan

One pull request each, in this order. Each stands on its own.

### 1. Correct the preset's description

- **Change:** in `usnpw/cli/pwgen_cli.py:29`, replace the text with `preset: 512 random bits as base64url`, close to the Rust wording.
- **Accept when:** `grep -rin "post-quantum" usnpw crates` finds nothing, the output of `--max-entropy` is unchanged, and `py .\tools\release.py preflight` passes.
- **Effort:** minutes. No decision needed beyond the go-ahead.

### 2. Document the position and pin the export format

- **Change:** a short "Quantum computers" section in `THREAT_MODEL.md` with the first two statements above and the list of what is outside the project's control. One sentence each in `docs/ENCRYPTED_EXPORT.md` and under "What is not covered" in `docs/RELEASE_SIGNING.md`. In `crates/usnpw-export/src/lib.rs`, extend `round_trips_at_the_real_cost` to check that the header has exactly one `-> ` line and that its cost is 18.
- **Accept when:** the test fails if `WORK_FACTOR` changes or a second recipient appears, the documents say nothing beyond the wording above, and the Rust checks in `CONTRIBUTING.md` pass.

### 3. Ten words for generated export passphrases

*Needs decision 2.*

- **Change:** a constant for export passphrases, 10 words, used in `crates/usnpw-cli/src/export.rs:65` and `crates/usnpw-app/src/main.rs:283`. Leave `DEFAULT_PASSPHRASE_WORDS` at 7. Update `docs/ENCRYPTED_EXPORT.md:14` and item 8 of the mitigations in `THREAT_MODEL.md`.
- **Accept when:** a blank passphrase gives 10 words in both programs, a test checks at least 110 bits, a file made by the previous version still opens, `age --decrypt` opens a new one, and `usnpw passphrase` still gives 7 words.

### 4. A second signature on releases

*Needs decisions 3 and 4.*

- **The owner first:** makes a key with `minisign -G` (version 2 or later) on their own computer, protects it with a passphrase, keeps an offline backup, and publishes the public key in one place outside GitHub.
- **Change:** add the public key as `packaging/release-key-slh-dsa.pub`. In `docs/RELEASE_SIGNING.md`, add it to the key section and the list of files, add a check for users, and extend "Make a release": after checking the draft's GPG signature and build record, sign `SHA256SUMS`, check the result with a second program, and upload `SHA256SUMS.minisig2` to the draft before publishing. Add the key to `SECURITY.md`. Document the threat-model reasons, what a missing signature means, and how to replace the key, as `CONTRIBUTING.md` asks. The workflow does not change.
- **For users:** `minisign -Vm SHA256SUMS -P <key>`, in addition to the GPG steps, which stay. Recommend checking both.
- **Accept when:** a rehearsal on a draft that is then discarded passes with `minisign` 2 and `rsign2`, a changed `SHA256SUMS` is rejected by both, the documented steps work on Windows, macOS and Linux, and no secret was added to GitHub.

### 5. Review, not a pull request

Look again in **mid-March 2027** and in **July 2027**, or earlier if one of these happens:

| When | Then |
|---|---|
| The algorithm behind the NSA's advisory is named, or an attack is published | revise the update of 2026-12-29 at once |
| RSA is named as well | the second signature becomes the only reliable one: do not publish a release without it |
| Sigstore's post-quantum service opens (target: mid-2027) and `actions/attest` uses it | update the action, and the documentation |
| GnuPG can make post-quantum signatures | consider a new GPG key |
| GitHub verifies post-quantum commit signatures | consider them for commits and tags |
| Minisign 2 is audited, or a flaw is found | revise finding 4 |
| A credible estimate brings Grover on scrypt within reach | revise finding 2 |

## Decisions for the owner

1. **v0.2.0.** Publish it with the RSA signature only, or keep it as a draft until pull request 4 is merged? *Recommended: publish. The risk is years away, and nothing in the release is wrong.*
2. **Ten words for exports?** *Recommended: yes. It is cheap, but it is not urgent.*
3. **Who holds the second key, and where?** *Recommended: the owner, offline, with a backup.* If nobody can commit to that, signing in the workflow still gives the quantum gain, but not the protection from a stolen account.
4. **Adopt Minisign 2 now, or wait?** *Recommended: now, beside GPG. Since the update, waiting is no longer recommended.*
5. **Which place outside GitHub** publishes the keys? `REL-04` in `.planning/REQUIREMENTS.md` already asks for the fingerprint to appear outside the release itself.

## Open questions

- **Which algorithm the NSA's advisory is about.** See the update.
- **CNSA 2.0 and the advisory itself** were not read. The NSA's servers refused the downloads, on both dates, so statements about them rest on quotations in other sources. No recommendation depends on CNSA 2.0. The urgency of the second signature does depend on the advisory.
- **GitHub and post-quantum commit signatures.** User discussions from late 2026 say that GitHub does not accept them. No official statement was found, and GitHub's list of supported key types was not checked.
- **Scrypt on a quantum computer.** No complete circuit has been published. The estimate in finding 2 is ours.
- **The original `minisign` 2.0.1 program** was not run, only the Rust and Go versions. The Go project tests itself against files made by version 2.0.
- **Which Linux distributions other than Debian carry Minisign 2** was not settled.
- **The next RSA estimates.** They have fallen quickly, which argues for having the second key in place early.

## Sources

S1 to S18 were read on 2026-12-27, S19 to S26 on 2026-12-29.

| | Source | Kind |
|---|---|---|
| S1 | [age and post-quantum cryptography](https://age-encryption.org/pq-warning) | project statement |
| S2 | Zalka, [Grover's quantum searching algorithm is optimal](https://arxiv.org/abs/quant-ph/9711070), Phys. Rev. A 60 (1999); abstract | peer-reviewed |
| S3 | [NIST PQC FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs), answer of 2018-11-18 | standards body |
| S4 | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), final, October 2026: sections 3.1.1–3.1.2 and 4.1, tables 1–3 and 6–8 | standards body |
| S5 | Amy and others, [Estimating the cost of generic quantum pre-image attacks on SHA-2 and SHA-3](https://arxiv.org/abs/1603.09383), 2016 | paper |
| S6 | Vickers-Hayes, McAleese, Murray, [Fewer Guesses, Expensive Guesses](https://arxiv.org/abs/2612.06234), 2026-12-03 | **preprint** |
| S7 | [The age file encryption format](https://c2sp.org/age), version 1.1.0 | specification |
| S8 | [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914), scrypt | specification |
| S9 | [NIST call for proposals](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf), 2016, section 4.A.5 | standards body |
| S10 | Gidney, [How to factor 2048 bit RSA integers with less than a million noisy qubits](https://arxiv.org/abs/2505.15917), 2025, and [the 2019 estimate](https://arxiv.org/abs/1905.09749); abstracts | paper |
| S11 | [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile), 2026-01-23: sections 2.1, 5.3, 5.3.4 and B.1.2 | government guidance |
| S12 | [Post-Quantum Cryptography for Sigstore](https://blog.sigstore.dev/pqc-sigstore/), 2026-10-02 | project statement |
| S13 | [GnuPG 2.5.24](https://www.gnupg.org/download/index.html), source and `NEWS` | source code |
| S14 | [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980), June 2026, and the `NEWS` of `sequoia-sq` 1.5.1 | specification, source code |
| S15 | Sigstore `protobuf-specs` 0.5.2, `sigstore_common.proto`; Fulcio 1.10.2, `docs/setup.md` | source code |
| S16 | [OpenSSH release notes](https://www.openssh.org/releasenotes.html), 10.4 and 10.6 | project statement |
| S17 | [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes), seen as a search result only | project statement |
| S18 | [Minisign](https://jedisct1.github.io/minisign/), and the source of `rsign2` 0.7.0 and `aead.dev/minisign` 0.4.0 | project statement, source code |
| S19 | Valsorda, [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/), 2026-12-02, with quotations from the [press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), the joint statement and the [advisory PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) | expert analysis; the originals were blocked |
| S20 | Ivezic, [What I'm Hearing About a Possible P-256 Break](https://postquantum.com/post-quantum/is-p256-broken/) and [an overview of responses](https://postquantum.com/pqc-migration-timelines/pqc-response-nsa-warning/), updated 2026-12-27 | commentary, partly from unnamed sources |
| S21 | [The Pinnacle Architecture](https://arxiv.org/abs/2602.11457), February 2026; abstract | **preprint** |
| S22 | [Shor's algorithm compiled on cat qubits](https://arxiv.org/abs/2610.37839), October 2026; abstract | **preprint** |
| S23 | Koch on [gnupg-devel](http://www.mail-archive.com/gnupg-devel@gnupg.org/msg01105.html), 2026-12-03 | project statement, seen as a search result only |
| S24 | Sigstore, [root-signing issue 511](https://github.com/sigstore/root-signing-staging/issues/511) and [community issue 807](https://github.com/sigstore/community/issues/807) | project plans, seen as search results only |
| S25 | Denis, [Minisign 2 is here](https://00f.net/2026/12/04/minisign2/), 2026-12-04 | project statement |
| S26 | [Debian's package page](https://packages.debian.org/sid/misc/minisign) | seen as a search result only |

Also read: [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) in part, Grassl and others on [Grover against AES](https://arxiv.org/abs/1512.04965), Valsorda on [quantum timelines](https://words.filippo.io/crqc-timeline/), GitHub's documentation of [artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations), and the source of `age` 1.4.0.

## Appendix: research log

Rounds 1 to 3 took place on 2026-12-27, round 4 on 2026-12-29.

### Starting points, checked again

| Lead | Result |
|---|---|
| Exports use a passphrase only, so Shor does not apply | confirmed, in the code and by the `age` project |
| scrypt 18, 256 MiB, 12 characters | confirmed; 260 MiB measured |
| 7 words, 77 bits; limit at 75 | confirmed |
| Randomness through `getrandom` | confirmed |
| "Post-quantum margin" | confirmed, and not justified. The Rust command has the preset without the claim |
| GPG key algorithm unknown | RSA-4096 |
| `p384` arrives through `hpke` | confirmed, with `p521` and `x-wing` as well; none is used |

### Round 1, broad

| Question | Answer | Confidence |
|---|---|---|
| Is NIST's transition report final? | yes, October 2026 | high |
| Does OpenPGP have post-quantum signatures? | yes, RFC 9980, June 2026 | high |
| Does `age` have post-quantum support? | yes, for keys; passphrases never needed it | high |
| Can Sigstore sign with ML-DSA? | only in private, experimental setups | high |
| Does Grover threaten passwords? | one directly relevant paper found | medium |

**Changed:** release signing became the only real gap. Raising the entropy defaults was dropped as a likely recommendation.

### Round 2, deep

| Question | Answer | Confidence |
|---|---|---|
| Can GnuPG sign with a post-quantum algorithm? | no, by its source code | high |
| Is there a tool that ordinary users can run? | Minisign 2, released this month | high |
| Do independent versions agree? | yes, Rust and Go, tried here | high |
| Which passphrase does `age` generate? | 10 words, 110 bits | high |
| How strong is the file key? | 128 bits | high |

**Changed:** "wait for GnuPG" became "add Minisign 2 beside GPG". The 10-word option was added. "256-bit" was ruled out as a description of exports.

### Round 3, adversarial

| Attempt to disprove | Outcome |
|---|---|
| "128-bit SLH-DSA is enough everywhere" | **disproved.** BSI recommends Categories 3 and 5 only. Recorded as a limit, and conformity claims were ruled out |
| "Only small RSA keys are affected" (the 2024 draft, still widely quoted) | **outdated.** The final report covers every size |
| "NIST will publish an even faster timeline", dated 2026-12-03 in one secondary source | no confirmation found; not used |
| "Minisign 2 has been reviewed" | no audit found; the reason to keep GPG beside it |
| "7 words are as strong as AES-128 thanks to scrypt" | **disproved** by our own count: 2^115 against 2^143 gates |
| "scrypt has been costed for quantum computers" | no; the estimate is marked as ours |
| "A second key in the workflow is as good as one offline" | **disproved** by the project's own documentation |
| "GitHub will verify post-quantum commits" | no official support found |

**Changed:** no recommendation was reversed. The signing key moved from the workflow to the owner, and the limits and forbidden claims were added.

A final search on Sigstore's schedule, OpenSSL, GitHub commit signatures and scrypt changed nothing, so the research stopped there.

### Round 4, independent check on 2026-12-29

| Check | Outcome |
|---|---|
| The published v0.2.0 | GPG signature good, RSA-4096, fingerprint as documented; the checksum of the Linux x64 archive matches |
| The estimates in finding 2 | recalculated: 2^23 calls per guess, about 162,000 years, 2^115 and 2^148 gates. Confirmed |
| Steps 1 to 3 | present in the code; the tests of `usnpw-core` and `usnpw-export` and `cargo deny` pass |
| "All classical signatures are equal here" | **disproved.** The build record uses P-256 and agent commits use Ed25519; the GPG key uses neither |
| "Only a quantum computer threatens the signatures" | **no longer safe to say**, because of the NSA's advisory |
| "Waiting until July 2027 costs little" | **withdrawn** |
| "Fewer than a million qubits is the current estimate" | **outdated** |
| "GnuPG has no plan for post-quantum signatures" | it has, for early summer 2027 |
| GitHub verifies post-quantum commits | still no sign of it |
| Minisign 2 audited, or a flaw found | neither found |

**Changed:** the order and urgency, not the direction. Step 3a was added, and advice against moving to elliptic curves. No finding about secrets or export files changed.

### Sources that could not be used

| Source | Reason |
|---|---|
| NSA: CNSA 2.0, the advisory of December 2026 and its press release | the servers refused the downloads |
| `www.mail-archive.com` | could not be reached, although allowed |
| NIST, IETF, BSI, GnuPG and others | blocked at first; read after the owner allowed them |
| The `minisign` repository on GitHub | outside this session's access; the project's website and the published packages were used |
