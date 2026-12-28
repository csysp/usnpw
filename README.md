# usnpw

[![CI Matrix](https://github.com/csysp/usnpw/actions/workflows/ci-matrix.yml/badge.svg)](https://github.com/csysp/usnpw/actions/workflows/ci-matrix.yml)
[![CodeQL](https://github.com/csysp/usnpw/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/csysp/usnpw/actions/workflows/github-code-scanning/codeql)
[![Release](https://github.com/csysp/usnpw/actions/workflows/release-artifacts.yml/badge.svg)](https://github.com/csysp/usnpw/actions/workflows/release-artifacts.yml)

usnpw is a private, offline command that creates **usernames** and **passwords** on your own computer. Type `usnpw` and it prints one of each. It has no account, no telemetry and no background service, and it opens no network connection.

![Three layers: your system at the bottom supplies the randomness, usnpw in the middle checks and builds, you at the top receive the login](docs/img/banner.svg)

## Documentation

Start with setup, then read what you need.

- **Start:** [setup](docs/SETUP.md)
- **Use:** [advanced usage](docs/ADVANCED_USAGE.md), [JSON output](docs/JSON_OUTPUT.md), [encrypted export](docs/ENCRYPTED_EXPORT.md), [desktop app](docs/DESKTOP_APP.md), [AI agents](docs/AI_AGENTS.md)
- **Architecture:** [architecture](docs/ARCHITECTURE.md), [threat model](THREAT_MODEL.md)
- **Maintain:** [performance](docs/PERFORMANCE.md), [release signing](docs/RELEASE_SIGNING.md), [contributing](CONTRIBUTING.md), [security policy](SECURITY.md)

## Two versions of the command

usnpw is moving from Python to Rust. Both versions install a command called `usnpw`, and the Rust one keeps the Python commands and flags.

| | Python | Rust (in development) |
|---|---|---|
| Passwords, tokens and mnemonics | yes | yes |
| Usernames for a platform | yes | yes |
| Login for one platform (`pair`) and passphrases | no | yes |
| JSON, clipboard copy, shell completions | no | yes |
| Encrypted export | no | yes |
| Server for AI agents | no | yes |
| Published downloads | Windows only, up to v0.1.2 | from version 0.2.0 |

> **Note:** if you have v0.1.2 or older, update to the [latest release](https://github.com/csysp/usnpw/releases/latest). The old versions put a short marker into every username, which can give it away as made by usnpw, and their `--format bip39` does not work.

Learn more: [Setup](docs/SETUP.md)

## Quick start

[Download](docs/SETUP.md#download) usnpw for Windows, macOS or Linux. Or, with [Rust](https://rustup.rs) installed, run this in a clone of the repo:

```bash
cargo install --locked --path crates/usnpw-cli
```

Then ask for a login, for passwords or for usernames:

```bash
usnpw
usnpw -n 5 -l 24
usnpw username -n 20 --profile reddit
```

Learn more: [building the Python version](docs/SETUP.md#build-the-python-version)

## Passwords from the system's random source

Every password is drawn from the random source of your operating system, and nothing else is used if that fails. The default is 20 characters, about 128 bits. If your settings give a secret that can be guessed, under 75 bits, usnpw still prints it but warns you.

```bash
usnpw -n 5 -l 24 --show-meta
usnpw passphrase
```

Learn more: [Advanced usage](docs/ADVANCED_USAGE.md)

## Usernames that fit a platform

A **profile** holds the username rules of one platform: length, letter case and punctuation. The names carry no counter or tag, and within one batch they share no words unless you allow it. usnpw is offline, so it cannot tell you whether a name is taken.

```bash
usnpw username -n 200 --profile reddit --allow-token-reuse
usnpw pair --profile github --every-class
```

Profiles: `generic`, `reddit`, `x`, `github`, `discord`, `facebook`, `linkedin`, `instagram`, `pinterest`, `snapchat`, `telegram`, `tiktok`, `douyin`, `vk`, `youtube`. To ask for another one, open an [issue](https://github.com/csysp/usnpw/issues).

Learn more: [the rules of each profile](docs/ADVANCED_USAGE.md#profile)

## Copy without showing

With `--copy` the password goes to the clipboard and never to the screen. The clipboard is cleared after 45 seconds, or at once if you press Ctrl+C.

```bash
usnpw --copy
```

## Save to an encrypted file

`--export` writes the result to a new file that only a passphrase opens. Lose the passphrase and the file cannot be opened again.

```bash
usnpw pair --profile github --export github.age
usnpw decrypt github.age
```

Learn more: [Encrypted export](docs/ENCRYPTED_EXPORT.md)

## Logins for an AI agent

`usnpw mcp` lets an AI agent create a login for you. The agent gets the username. The password goes to your clipboard or to a private folder, and never into the agent's reply.

```bash
usnpw mcp
```

Learn more: [AI agents](docs/AI_AGENTS.md)

## What is not protected

usnpw cannot help in these cases:

- **A computer that has been taken over.** Malware, a keylogger or a memory scraper can read what usnpw makes.
- **The terminal.** A printed password stays in the scrollback, and in any log of the session.
- **The clipboard.** While a password is on it, any program running as you can read it. Clipboard managers may ignore the request to skip it.
- **An agent with its own access.** One that can read your clipboard or files, for example through a shell tool, can read a delivered password.
- **A stolen export file.** Whoever has a copy can guess its passphrase without limit.
- **The memory of the Python version.** It cannot wipe a password from memory. The Rust version wipes the buffers it owns, but not copies made by the terminal, the clipboard or the CPU stack.

Learn more: [Threat model](THREAT_MODEL.md)

## Layout

```
usnpw/                     the Python version, standard library only
  cli/                     flags and commands
  core/                    checks and generators
crates/usnpw-core/         the Rust generators; prints nothing, reads no files
crates/usnpw-export/       encrypts and opens export files
crates/usnpw-clipboard/    clipboard copies that clear themselves
crates/usnpw-cli/          the Rust command and agent server
crates/usnpw-app/          the desktop app
packaging/                 installers, packages and signing of the Rust version
tools/release.py           checks, builds, packages and installs the Python version
tests/                     tests of the Python version
docs/                      these pages; pictures in docs/img/
```

## Running the tests

```bash
python3 -m unittest discover -s tests
cargo test --workspace --locked
```

One Rust test runs the examples in this file and in three of the pages, so an example that stops working fails the suite. Examples that need a clipboard, a passphrase or an agent are left out.

Learn more: [Contributing](CONTRIBUTING.md)

## License

This project is licensed under GNU GPLv3 (`GPL-3.0-only`). See [`LICENSE`](LICENSE).
