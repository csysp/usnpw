# Architecture

usnpw is one local program with three layers: a **command** that reads the flags, **checks** that refuse what cannot work, and **generators** that build the result. Nothing runs in the background, and nothing is kept for the next call.

![A request goes from the command to the checks to the generator, which draws on the system's random source. The result goes to the terminal, or in the Rust version to the clipboard or a file](img/how-a-request-runs.svg)

## The way of a request

1. The command turns the flags into a typed request.
2. The checks test it and fill in the defaults. A request that cannot work is refused with an error, and never bent into one that can.
3. The generators build the result inside the process, with random bytes from the operating system.
4. The command prints the result and ends. The agent server is the exception: it answers until its client closes the connection.

Both versions follow this path. The Python version is the reference, and the Rust version will replace it.

## The Python version

It uses the standard library only.

| Layer | Path | What it does |
|---|---|---|
| Command | `usnpw/cli/usnpw_cli.py` | chooses between `password` and `username` |
| Command | `usnpw/cli/pwgen_cli.py` | reads the password flags |
| Command | `usnpw/cli/opsec_username_cli.py` | reads the username flags |
| Checks | `usnpw/core/password_service.py` | tests a password request and runs it |
| Checks | `usnpw/core/username_service.py` | tests a username request, runs it and keeps names unique in memory |
| Checks | `usnpw/core/models.py` | the types of requests and results, and the limits |
| Generators | `usnpw/core/password_engine.py` | passwords, tokens, hashes and mnemonics |
| Generators | `usnpw/core/password_entropy.py` | estimates strength for `--show-meta` |
| Generators | `usnpw/core/username_generation.py` | builds a candidate and tests it against the rules |
| Generators | `usnpw/core/username_lexicon.py` | the words, and the part of them a batch may use |
| Generators | `usnpw/core/username_schemes.py` | the patterns, and the balance between them |
| Generators | `usnpw/core/username_policies.py` | the rules of each platform |
| Generators | `usnpw/core/username_uniqueness.py` | finds words that were used before |

## The Rust generators

> **Note:** the Rust version is in development.

`crates/usnpw-core` serves the command and the desktop app. It makes values and returns them. It never prints, reads files or opens connections.

| Path | What it does |
|---|---|
| `src/random.rs` | unbiased choices from the system's random source |
| `src/secret.rs` | text that is wiped when dropped and hidden from debug output |
| `src/password.rs`, `src/encode.rs`, `src/bip39.rs` | passwords, passphrases, tokens, encodings and mnemonics |
| `src/username.rs`, `src/schemes.rs`, `src/pools.rs`, `src/platform.rs` | usernames |
| `tests/vectors.tsv` | expected results, written by the Python version with `tools/gen_vectors.py` |

## The Rust command

`crates/usnpw-cli` builds the `usnpw` command on top of the generators.

| Path | What it does |
|---|---|
| `src/args.rs`, `src/main.rs`, `src/output.rs` | flags, commands, text and JSON output |
| `src/failure.rs` | errors with a fixed code and exit status |
| `src/clipboard.rs` | copies a secret and clears it later |
| `src/export.rs` | `--export`, `decrypt` and the passphrase prompts |
| `src/mcp.rs` | the agent server; a secret leaves it only through its `Delivery` type, never through a reply |

`crates/usnpw-export` encrypts and opens `age` files, and writes them so that no other file is replaced. The desktop app uses it too.

`crates/usnpw-clipboard` clears copied secrets on a timer. For the desktop app it runs as a second process, which clears the clipboard even if the app is killed.

`crates/usnpw-app` is the desktop app, built with Slint. A secret is not passed to the window until you show it.

Learn more: [AI agents](AI_AGENTS.md), [Encrypted export](ENCRYPTED_EXPORT.md), [Desktop app](DESKTOP_APP.md)

## Where the versions differ

| | Python | Rust |
|---|---|---|
| Strength shown | an estimate for each password | the strength of the settings |
| Secrets in memory | cannot be wiped | the buffers it owns are wiped |
| Mnemonic words | a file in `usnpw/data/`, chosen with `--bip39-wordlist` | the official English list, built in |
| Third-party code | none | packages pinned in `Cargo.lock` |

Learn more: [Threat model](../THREAT_MODEL.md)

Previous: [AI agents](AI_AGENTS.md) · Next: [Performance](PERFORMANCE.md)
