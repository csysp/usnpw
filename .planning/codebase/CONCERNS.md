# Codebase Concerns

**Analysis Date:** 2026-12-27, at commit `3776bc1`

## Verdict

**The secrets are strong. The username generator is not fit for its purpose until the stream tag is removed. The runtime is a poor base for a cross-platform GUI.**

- **Keep the design and logic.** Randomness comes from `os.urandom` and `secrets`, with no bias, seeding or fallback found. The default password carries 128 bits. The service layer is clean.
- **Fix the defects below** before anything is ported.
- **Replace the runtime (approved 2026-12-27).** Python cannot reliably wipe a secret from memory, because strings are immutable and copied freely. One-file PyInstaller binaries unpack themselves to a temporary directory at each start. Neither makes generated secrets guessable.

"Enhanced crypto" therefore does not mean a better random generator. It means the parts that do not exist yet: encrypted export and memory hygiene.

## Defects (reproduced)

| ID | Severity | Finding | Where |
|----|----------|---------|-------|
| FIX-01 | High | Every single-shot username contains a lone-character segment such as `s-` or `_f`: 1,000 of 1,000 on each of generic, reddit, x, github and discord, against 5.2% on generic with tagging off. On `generic`, separator and tag position are also locked together (`_` at the end, `-` at the start, `.` in the middle). An observer can sort these usernames from ordinary ones. | `username_uniqueness.apply_stream_tag` |
| FIX-02 | High | `--format bip39` always fails. The loader reads `usnpw/data/bip39_en.txt`; the list is at `BIP39_WORDLIST.txt`. Binaries do not include it. Broken since `1a96fea`. | `password_engine.py`, `tools/release.py` |
| FIX-06 | Medium | `--format sha512 --bytes 1` prints 128 hex characters holding 8 bits of entropy, with no warning. | `password_service.py` |
| FIX-03 | Low | The symlink check runs after `resolve()`, so it never fires. The containment check is a string prefix, so a link into a sibling such as `data_evil/` is accepted. Needs write access to the install. | `password_engine.load_bip39_wordlist` |
| FIX-04 | Low | Length and bytes have no upper limit, although count does. | `password_service.py` |
| FIX-05 | Low | `--group` is silently ignored for passwords. | `password_service.py` |
| FIX-07 | Medium | README and release docs describe Linux and macOS downloads that CI has not built since `1a96fea`. | `.github/workflows/` |
| FIX-08 | Medium | 36% to 45% of single usernames are cut mid-word at the length limit and 42% to 50% are exactly 16 characters (generic, reddit, github). Measured after FIX-01. | `username_generation.normalize_for_platform` |

**Status, 2026-12-27:** FIX-01 to FIX-06 and FIX-08 are fixed. FIX-07 is changed but unconfirmed on macOS and Windows.

## Other findings

- 8.4% of default passwords lack one of the four character classes, so some sites will reject them (GEN-01).
- `--show-meta` shows a pattern score labelled as entropy. Entropy belongs to the generator, not to one output (CORE-05).
- `crock32check` pads bits on the right, so its text and check symbol differ from Crockford's integer-based definition. Other tools accept the check symbol but read a different number. `crock32` has the same padding. Fixed in the Rust core on 2026-12-29; the Python version is unchanged.
- GitHub Actions are pinned by tag, not commit, and the release job has write access.
- The GPG public key ships beside the files it verifies, so it does not protect against a compromised release (REL-04).
- Usernames are unique within one run only. The tool keeps no history, by design.

## Not covered

No review of Windows or macOS behaviour, which needs those systems. Platform username rules were read but not checked against each site's current policy.
