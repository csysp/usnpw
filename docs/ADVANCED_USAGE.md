# Advanced usage

This page describes the settings behind the defaults: what a **format**, a **profile** and a **batch** are, how strength is measured, and what to do when a request does not fit.

Commands marked *Rust only* are not in the Python version.

## Strength

The strength of a secret is the number of **bits** an attacker has to guess. It follows from the settings and not from what one result looks like. `--show-meta` prints it beside each result.

```bash
usnpw -n 3 -l 24 --show-meta
usnpw --format sha512 --bytes 16 --show-meta
```

| Quality | Bits |
|---|---|
| `bad` | 0 |
| `poor` | under 40 |
| `weak` | 40 to under 75 |
| `good` | 75 to under 100 |
| `excellent` | 100 or more |

Under 75 bits you get a warning on standard error, and the result all the same.

> **Note:** the Python version looks at each password as well. It searches for words, repeats, sequences, keyboard walks and dates, a model of its own inspired by zxcvbn, and may show a lower figure for one result than for the next. The Rust version leaves this out, because a random password is as strong as its settings.

## Format

A format is the shape of a secret. The default, `password`, picks characters from an alphabet. The others encode random bytes.

| Format | What you get | Its own flags |
|---|---|---|
| `password` | random characters | `--length`, `--charset`, `--symbols`, `--no-symbols` |
| `hex`, `base64`, `base64url`, `crock32`, `crock32check`, `base58`, `base58check` | random bytes as text | `--bytes` or `--bits`; 32 bytes by default |
| `sha256`, `sha512`, `sha3_256`, `sha3_512`, `blake2b`, `blake2s` | the hash of random bytes | the same, and `--out-enc` |
| `uuid` | a random UUID | none |
| `bip39` | a mnemonic of words with a checksum | `--words` (12, 18 or 24), `--delim` |

```bash
usnpw --format hex --bits 128
usnpw --format bip39 --words 12
usnpw --max-entropy
```

`crock32` and `crock32check` follow [Crockford's definition](https://www.crockford.com/base32.html): the bytes are one integer, padded with zero bits on the left, and the check symbol is that integer modulo 37.

> **Note:** the Python version, and the Rust version up to 0.2.1, pad on the right. For most lengths, other tools read a different number from that text. Lengths that are a multiple of 5 bytes are the same in both.

`--max-entropy` is a preset: 512 random bits as `base64url`. `--group` splits a result into blocks, except for `uuid` and `bip39` and with this preset.

A hash does not add strength. `--format sha512 --bytes 1` prints a long text that has only 256 possible values, and you are warned.

### Passwords for strict sites

*Rust only.* `--every-class` makes sure that a password has a lowercase letter, an uppercase letter, a digit and a symbol. `--no-lookalikes` leaves out `0 O o 1 l I |`, for a password that you have to type from paper.

```bash
usnpw --every-class --no-lookalikes
```

### Passphrases

*Rust only.* A passphrase is made of random words, 11 bits each. Seven words, the default, give 77 bits.

```bash
usnpw passphrase
usnpw passphrase --words 9 --delim .
```

## Profile

A profile holds the username rules of one platform. usnpw keeps to them by itself. A length you ask for is narrowed to what the platform allows, and the default is 8 to 16 characters.

| Profile | Length | Capital letters | Punctuation |
|---|---|---|---|
| `generic` | 1 to 32 | yes | `.` `_` `-` |
| `reddit` | 3 to 20 | yes | `_` `-` |
| `x` | 4 to 15 | no | `_` |
| `github` | 1 to 39 | no | `-` |
| `discord` | 2 to 32 | no | `.` `_` |
| `facebook` | 5 to 50 | no | `.` |
| `linkedin` | 3 to 100 | no | `-` |
| `instagram` | 3 to 30 | no | `.` `_` |
| `pinterest` | 3 to 30 | no | `_` |
| `snapchat` | 3 to 15 | no | `.` `_` `-` |
| `telegram` | 5 to 32 | no | `_` |
| `tiktok` | 2 to 24 | no | `.` `_` |
| `douyin` | 2 to 24 | no | `.` `_` |
| `vk` | 5 to 32 | no | `.` `_` |
| `youtube` | 3 to 30 | no | `.` `_` `-` |

These are the rules usnpw applies. A platform can change its own at any time.

```bash
usnpw username -n 10 --profile github --show-meta
```

With `--show-meta` each username shows the pattern, the separator and the case style it was built with. The separator is the one chosen at first: the platform's rules may have removed it since.

*Rust only.* `pair` makes a username for a profile and a password with it:

```bash
usnpw pair --profile github --every-class
```

## Batch

A batch is what one `usnpw username` call makes. The names in a batch are varied against each other: no word is used twice, no pattern takes over, and no name starts with a digit. usnpw stores nothing, so two batches do not know about each other.

| Flag | Default | What it does |
|---|---|---|
| `--count` | 10 | how many usernames |
| `--min-len`, `--max-len` | 8 and 16 | shortest and longest name |
| `--disallow-prefix` | none | refuses names that start with this text; can be repeated |
| `--disallow-substring` | none | refuses names that contain this text; can be repeated |
| `--allow-leading-digit` | off | accepts names that start with a digit |
| `--history` | 10 | how many recent names a new one is varied against |
| `--max-scheme-pct` | 0.28 | the share of a batch that one pattern should not pass, 0.10 to 0.80 |
| `--pool-scale` | 4 | how much of the vocabulary a batch may use, 1 to 6 |
| `--initials-weight` | 0 | how often the initials pattern is used; 0 turns it off |
| `--allow-token-reuse` | off | lets names in a batch share words |

### Large batches

Each word is used once, so a batch of several thousand names runs out of words. usnpw then prints an error with a number that works, and no usernames. To go on, ask for fewer, or let the names share words:

```bash
usnpw username -n 500 --profile reddit --allow-token-reuse
```

This is faster too. The price is that parts come back in several names, so somebody who sees more than one of them may notice.

Learn more: [Performance](PERFORMANCE.md)

## Copy instead of print

*Rust only.* `--copy` puts one secret on the clipboard, prints nothing secret and waits. It clears the clipboard after 45 seconds, or after the time you give, up to an hour. Ctrl+C clears it at once. Text that you have copied since is left alone.

```bash
usnpw --copy
usnpw pair --profile github --copy --clear-after 20
```

> **Note:** usnpw asks clipboard history and cloud sync to skip the entry, but a clipboard manager may ignore that. On Windows and macOS a program that is killed outright cannot clear the clipboard.

## Save instead of print

*Rust only.* `--export` writes the results to a new encrypted file, and `usnpw decrypt` opens it.

Learn more: [Encrypted export](ENCRYPTED_EXPORT.md)

## Limits

These hold for the Rust version. A request beyond them is refused.

| What | Most |
|---|---|
| Passwords or passphrases per call | 10,000 |
| Password length | 4,096 characters |
| Random bytes for a format | 4,096 |
| Words in a passphrase | 100 |
| Usernames per call | 100,000, if words may repeat |

## Test the random source

This looks for gross faults in your system's random source, such as repeated blocks. It is a health check and no certificate.

```bash
python3 ./tools/rng_health_probe.py
```

On Windows: `py .\tools\rng_health_probe.py`

## Good and bad habits

| Avoid | Prefer |
|---|---|
| Making a password shorter until the site accepts it | Keeping the length and dropping what the site refuses, for example with `--no-symbols` |
| Reading a long hash as a strong secret | Looking at the bits with `--show-meta` |
| Allowing shared words for names that nobody should connect | Asking for a smaller batch |

Previous: [Setup](SETUP.md) · Next: [JSON output](JSON_OUTPUT.md)
