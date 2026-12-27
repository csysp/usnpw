# JSON Output

Add `--json` to `password`, `username`, `passphrase` or `pair` to get one JSON document on standard output.

```bash
usnpw --json
usnpw username -n 3 --profile reddit --json
usnpw pair --profile github --json
```

## Success
| Field | Type | Present | Meaning |
|---|---|---|---|
| `schema_version` | integer | always | `1`. Changes only when a field below changes meaning or is removed; new fields may appear at any time |
| `kind` | string | always | `password`, `passphrase`, `username` or `pair` |
| `results` | array | always | One object per result |
| `results[].username` | string | `username`, `pair` | |
| `results[].password` | string | `password`, `passphrase`, `pair` | The secret, in any format. Left out with `--copy` |
| `results[].scheme`, `separator`, `case_style` | string | `username` | How the name was built |
| `entropy_bits` | number | except `username` | Strength of the settings, the same for every result |
| `quality` | string | except `username` | `bad`, `poor`, `weak`, `good` or `excellent` |
| `copied` | boolean | always | Whether the secret went to the clipboard |
| `warnings` | array of strings | always | For example, settings that give a weak secret |

## Failure
Standard output stays empty, and standard error carries:

```json
{"schema_version":1,"error":{"code":"invalid_request","message":"count must be between 1 and 10000"}}
```

| Code | Exit status | Meaning |
|---|---|---|
| `invalid_request` | 2 | The settings can never work |
| `exhausted` | 2 | No username or password fits the settings |
| `random_source_failed` | 1 | The operating system could not supply random bytes |
| `clipboard_unavailable` | 1 | There is no clipboard, or it could not be used |
| `wrong_passphrase` | 2 | The passphrase does not open the file, or the file was changed |
| `unreadable_file` | 1 | The file is damaged, incomplete or not a passphrase-encrypted `age` file |
| `file_unavailable` | 1 | The file could not be read or written |
| `output_failed` | 1 | The result could not be written |

With `--export`, the document goes into the encrypted file and standard output stays empty. `usnpw decrypt` has no `--json`, so its errors are plain text: `code: message`.

A mistyped flag or command is reported as plain text with exit status 2, even with `--json`.
