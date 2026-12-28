# Encrypted export

Encrypted export saves results to a file that only a **passphrase** opens, instead of printing them. usnpw writes nothing to disk unencrypted. Only the Rust version has it.

```bash
usnpw pair --profile github --export github.age
usnpw decrypt github.age
```

`--export` works with `password`, `username`, `passphrase` and `pair`, but not together with `--copy`.

## The passphrase

You are asked for a passphrase of at least 12 characters, twice. Leave it blank to have one of seven random words, 77 bits, made for you and shown once.

> **Note:** without the passphrase there is no way to open the file.

usnpw checks only the length. A long passphrase can still be easy to guess, and whoever has a copy of the file can try as often as they like. Every try costs them 256 MiB of memory, which slows them down.

A file contains no public-key cryptography, so a quantum computer has nothing to break but the passphrase.

## The file

- **It holds exactly what would have been printed**, so `--json` and `--show-meta` work with it.
- **It never replaces another file.** If the name is taken, you get an error.
- **Only you can read it**, on Linux and macOS. On Windows it takes the permissions of its folder, so another account may be able to copy the encrypted file.

## Open a file

`usnpw decrypt` asks for the passphrase and prints the contents. It takes about a second and 256 MiB of memory. If the passphrase is wrong, or the file is damaged or has been changed, it prints an error and none of the contents.

Learn more: [the error codes](JSON_OUTPUT.md#a-failure)

## Open it with another tool

The files use the standard [age](https://age-encryption.org) format, so other `age` tools can open them, on any system:

```bash
age --decrypt github.age
```

The other way round, `usnpw decrypt` opens `age` files from other tools if they are encrypted with a passphrase.

## In a script

`--passphrase-stdin` reads the passphrase from standard input, for `--export` and for `decrypt`. It is never accepted as an argument, because other programs can read those.

```bash
usnpw -n 20 --json --export logins.age --passphrase-stdin < passphrase.txt
```

## What is not protected

- **What you decrypt.** `usnpw decrypt` prints your passwords to the terminal, where they stay in the scrollback.
- **The outside of the file.** Its name, its dates and its approximate size can be seen by anyone who has it.
- **Deleted files.** Deleting an export does not reliably erase it from an SSD or a backup.

Learn more: [Threat model](../THREAT_MODEL.md)

## Good and bad habits

| Avoid | Prefer |
|---|---|
| Making up a passphrase in a hurry | Leaving it blank and saving the one you are shown |
| Keeping the passphrase next to the file | Keeping it in your password manager |
| Using exports as a password manager | Using them to move logins from one place to another: usnpw cannot search or edit them |

Previous: [JSON output](JSON_OUTPUT.md) · Next: [Desktop app](DESKTOP_APP.md)
