# JSON output

JSON output is one JSON document on standard output, made for scripts. Add `--json` to `password`, `username`, `passphrase` or `pair`. Only the Rust version has it.

```bash
usnpw --json
usnpw username -n 3 --profile reddit --json
usnpw pair --profile github --json
```

## A document

`usnpw username -n 1 --json` prints one line like this one, shown here on several:

```json
{
  "schema_version": 1,
  "kind": "username",
  "results": [
    { "username": "Dry_Card", "scheme": "adj_noun", "separator": "_", "case_style": "title" }
  ],
  "copied": false,
  "warnings": []
}
```

| Field | Type | Present | Meaning |
|---|---|---|---|
| `schema_version` | integer | always | `1`; see [below](#the-schema-version) |
| `kind` | string | always | `password`, `passphrase`, `username` or `pair` |
| `results` | array | always | one object per result |
| `results[].username` | string | `username`, `pair` | the username |
| `results[].password` | string | `password`, `passphrase`, `pair` | the secret, in any format; left out with `--copy` |
| `results[].scheme`, `separator`, `case_style` | string | `username` | how the name was built |
| `entropy_bits` | number | except `username` | strength of the settings, the same for every result |
| `quality` | string | except `username` | `bad`, `poor`, `weak`, `good` or `excellent` |
| `copied` | boolean | always | whether the secret went to the clipboard |
| `warnings` | array of strings | always | for example, settings that give a weak secret |

Learn more: [what the qualities mean](ADVANCED_USAGE.md#strength)

## The schema version

`schema_version` changes only when a field above changes its meaning or is removed. New fields may appear at any time, so a script should ignore those it does not know.

## A failure

Standard output stays empty, and standard error carries:

```json
{"schema_version":1,"error":{"code":"invalid_request","message":"count must be between 1 and 10000"}}
```

| Code | Exit status | Meaning |
|---|---|---|
| `invalid_request` | 2 | the settings can never work |
| `exhausted` | 2 | no username or password fits the settings |
| `random_source_failed` | 1 | the operating system could not supply random bytes |
| `clipboard_unavailable` | 1 | there is no clipboard, or it could not be used |
| `wrong_passphrase` | 2 | the passphrase does not open the file, or the file was changed |
| `unreadable_file` | 1 | the file is damaged, incomplete or not an `age` file encrypted with a passphrase |
| `file_unavailable` | 1 | the file could not be read or written |
| `output_failed` | 1 | the result could not be written |

Status 2 means that the request must change. Status 1 means that this computer could not carry it out.

> **Note:** a mistyped flag or command is reported as plain text with exit status 2, even with `--json`.

## With an encrypted file

With `--export` the document goes into the encrypted file, `warnings` included, and standard output stays empty. `usnpw decrypt` has no `--json`, so it reports its errors as plain text: `code: message`.

Learn more: [Encrypted export](ENCRYPTED_EXPORT.md)

## Good and bad habits

| Avoid | Prefer |
|---|---|
| Reading the text of `message` in a script | Reading `code`, which stays the same |
| Writing the document to a log | Taking the password out and leaving the rest: the document holds it as plain text |
| Ignoring `warnings` | Stopping when it is not empty |

Previous: [Advanced usage](ADVANCED_USAGE.md) · Next: [Encrypted export](ENCRYPTED_EXPORT.md)
