# Encrypted Export

Add `--export <file>` to save results to an encrypted file instead of printing them. Nothing is written to disk unencrypted.

```bash
usnpw pair --profile github --export github.age
usnpw decrypt github.age
```

You are asked for a passphrase of at least 12 characters. Leave it blank to have a strong one generated and shown once. **There is no way to open the file without it.**

- The file holds exactly what would have been printed, so `--json` and `--show-meta` work with it.
- An existing file is never replaced.
- `usnpw decrypt` prints nothing unless the whole file is intact and the passphrase is right.
- Decrypting prints your passwords to the terminal, so mind your scrollback.

## Opening files elsewhere
Files use the standard [age](https://age-encryption.org) format, so any `age` tool can open them, on any system:

```bash
age --decrypt github.age
```

`usnpw decrypt` also opens passphrase-encrypted files made by other `age` tools. Opening a file takes about a second and 256 MiB of memory, which is what slows down guessing.

## Scripts
Pipe the passphrase in. It is never accepted as an argument, because other programs can read those.

```bash
usnpw -n 20 --json --export logins.age --passphrase-stdin < passphrase.txt
```
