# Architecture

USnPw is a local-only CLI system with strict service boundaries.

## Architecture View

```mermaid
flowchart LR
    U[User] --> C[usnpw CLI Entry]
    C --> R[CLI Router]
    R -->|password| PWCLI[pwgen_cli]
    R -->|username| UNCLI[opsec_username_cli]

    PWCLI --> PWSVC[password_service]
    UNCLI --> UNSVC[username_service]

    PWSVC --> MODELS[core models]
    UNSVC --> MODELS

    PWSVC --> PWENG[password_engine]
    UNSVC --> POL[username_policies]
    UNSVC --> LEX[username_lexicon]
    UNSVC --> SCH[username_schemes]
    UNSVC --> GEN[username_generation]
    UNSVC --> UNI[username_uniqueness]

```

## Runtime Flow
1. CLI parses args and builds typed request models.
2. Service layer validates input and enforces policy defaults/fail-closed behavior.
3. Core generation modules produce outputs entirely in-process.
4. CLI prints results and exits with no background services.

## Entrypoints
| Path | Role |
|---|---|
| `usnpw` | Installed CLI command |
| `usnpw/cli/usnpw_cli.py` | Unified CLI router |

## CLI Layer
| Path | Role |
|---|---|
| `usnpw/cli/usnpw_cli.py` | Subcommand router (`password`, `username`) |
| `usnpw/cli/pwgen_cli.py` | Password argument parsing |
| `usnpw/cli/opsec_username_cli.py` | Username argument parsing |

## Service Layer
| Path | Role |
|---|---|
| `usnpw/core/password_service.py` | Password request validation and orchestration |
| `usnpw/core/username_service.py` | In-memory username orchestration and per-run uniqueness |
| `usnpw/core/models.py` | Typed request/response contracts |

## Generation Primitives
| Path | Role |
|---|---|
| `usnpw/core/password_engine.py` | Secret generation primitives |
| `usnpw/core/username_generation.py` | Candidate generation and constraint checks |
| `usnpw/core/username_lexicon.py` | Token pools and run subsets |
| `usnpw/core/username_schemes.py` | Scheme definitions and balancing |
| `usnpw/core/username_policies.py` | Platform normalization policies |
| `usnpw/core/username_uniqueness.py` | Token extraction and repeat checks |


## Rust Core (in development)
`crates/usnpw-core` will replace the Python core and serve both the CLI and the desktop app. It generates and returns values; it never prints, reads files or opens connections.

| Path | Role |
|---|---|
| `src/random.rs` | Unbiased choices from the OS random source |
| `src/secret.rs` | Text that is wiped when dropped and hidden from debug output |
| `src/password.rs`, `src/encode.rs`, `src/bip39.rs` | Passwords, tokens, encodings and mnemonics |
| `src/username.rs`, `src/schemes.rs`, `src/pools.rs`, `src/platform.rs` | Usernames |
| `tests/vectors.tsv` | Expected results written by the Python reference (`tools/gen_vectors.py`) |

Reported strength is the generator's entropy. The Python tool's per-output pattern score is not carried over: a random generator's output is as strong as its settings, whatever one sample looks like.

`crates/usnpw-cli` builds the `usnpw` command on top of it.

| Path | Role |
|---|---|
| `src/args.rs`, `src/main.rs`, `src/output.rs` | Flags, commands, text and JSON output |
| `src/clipboard.rs` | Copies a secret and clears it later |
| `src/export.rs` | `--export`, `decrypt` and passphrase prompts |
| `src/mcp.rs` | AI agent server. Secrets leave only through its `Delivery` type, never through a reply |

`crates/usnpw-export` encrypts and opens `age` files and writes them safely. The desktop app will use it too.
