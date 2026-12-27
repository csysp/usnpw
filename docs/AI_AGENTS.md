# AI Agents

`usnpw mcp` lets an AI agent create usernames, passwords and passphrases for you through the Model Context Protocol. It talks over standard input and output and opens no network connection.

**The agent never receives a password.** It gets the username and a note saying where the password went. You choose the place when you set the server up, and nothing the agent sends can change it.

| Start command | Where passwords go |
|---|---|
| `usnpw mcp` | Your clipboard, cleared after 45 seconds or when the agent's session ends |
| `usnpw mcp --secret-dir <folder>` | A new file per password in that folder. Delete each file once you have saved the password |

Use the folder if your agent exits as soon as it finishes, because the clipboard is cleared at that point.

## Setup
Most clients accept this configuration:

```json
{
  "mcpServers": {
    "usnpw": { "command": "usnpw", "args": ["mcp"] }
  }
}
```

## Tools
| Tool | Inputs | Returns |
|---|---|---|
| `generate_credentials` | `platform`, `length`, `symbols`, `every_class` | Username, strength, where the password went |
| `generate_password` | `length`, `symbols`, `every_class` | Strength, where the password went |
| `generate_passphrase` | `words` | Strength, where the passphrase went |
| `generate_usernames` | `platform`, `count`, `min_length`, `max_length` | Usernames |

## Limits
- Secrets below 75 bits are refused, so a web page that misleads the agent cannot make it choose a guessable password for you.
- 60 calls a minute, 50 usernames a call, passwords up to 128 characters, passphrases up to 24 words.

## Error codes
A failed call returns `{"error": {"code": "...", "message": "..."}}`.

| Code | Meaning |
|---|---|
| `invalid_request` | The inputs are wrong or over a limit |
| `too_weak` | The settings would give a guessable secret |
| `exhausted` | No username fits the inputs |
| `rate_limited` | Too many calls. Wait, then try again |
| `clipboard_unavailable`, `folder_unavailable` | The password could not be delivered. Nothing was handed over |
| `random_source_failed` | The operating system could not supply random bytes |

## What this does not protect against
An agent that can also read your clipboard or files, for example through a shell tool, can read a delivered password. The server asks agents not to, but cannot stop them.
