# AI agents

`usnpw mcp` is a server that lets an AI agent create usernames, passwords and passphrases for you, through the **Model Context Protocol**. It talks over standard input and output and opens no network connection. Only the Rust version has it.

![The agent asks usnpw for a login and gets the username, the strength and the place. The password goes to the clipboard or folder you chose. An agent with its own access can still read it there](img/agent-delivery.svg)

## The agent never receives a password

It gets the username and a note saying where the password went. You choose the place when you start the server, and nothing the agent sends can change it. So the password is not in the agent's conversation, wherever that is stored.

| Start command | Where passwords go |
|---|---|
| `usnpw mcp` | your clipboard, cleared after 45 seconds or when the agent's session ends |
| `usnpw mcp --secret-dir <folder>` | a new file per password in that folder |

Take the folder if your agent exits as soon as it finishes, because the clipboard is cleared at that point. Delete each file once you have saved the password: usnpw never does.

> **Note:** on Linux and macOS only you can read the files. On Windows they take the permissions of the folder, so choose one that other accounts cannot read.

## Set it up

Most clients accept this configuration:

```json
{
  "mcpServers": {
    "usnpw": { "command": "usnpw", "args": ["mcp"] }
  }
}
```

For a folder, use `"args": ["mcp", "--secret-dir", "<folder>"]`. `--clear-after` sets the seconds before the clipboard is cleared.

## An example: a login for GitHub

1. You ask your agent for a GitHub login.
2. The agent calls `generate_credentials` with the platform `github`.
3. usnpw makes both parts and puts the password on your clipboard.
4. The agent gets the username, the strength and the word `clipboard`, and tells you.
5. You paste the password into your password manager before the time is up.

## What an agent can ask for

| Tool | Inputs | Returns |
|---|---|---|
| `generate_credentials` | `platform` (required), `length`, `symbols`, `every_class` | username, strength, where the password went |
| `generate_password` | `length`, `symbols`, `every_class` | strength, where the password went |
| `generate_passphrase` | `words` | strength, where the passphrase went |
| `generate_usernames` | `platform`, `count`, `min_length`, `max_length` | usernames |

Learn more: [the platforms and their rules](ADVANCED_USAGE.md#profile)

## Limits on a request

An agent reads web pages and documents, and one of them may tell it to ask for something harmful. So the server refuses what a person could still do on the command line.

| Limit | Value |
|---|---|
| Strength of a secret | at least 75 bits |
| Calls | 60 a minute |
| Usernames | 50 a call |
| Password length | 128 characters |
| Passphrase length | 24 words |

An input that the server does not know is refused as well.

## When a call fails

A failed call returns `{"error": {"code": "...", "message": "..."}}`.

| Code | Meaning |
|---|---|
| `invalid_request` | the inputs are wrong or over a limit |
| `too_weak` | the settings would give a guessable secret |
| `exhausted` | no username fits the inputs |
| `rate_limited` | too many calls; wait, then try again |
| `clipboard_unavailable`, `folder_unavailable` | the password could not be delivered, and nothing was handed over |
| `random_source_failed` | the operating system could not supply random bytes |

## What is not protected

> **Note:** know these limits before you connect an agent.

- **An agent with its own access.** One that can also read your clipboard or files, for example through a shell tool, can read a delivered password. The server asks agents not to, but cannot stop them.
- **The clipboard.** While a password is on it, any program running as you can read it.
- **What was on the clipboard before.** Each password replaces it.

Learn more: [Threat model](../THREAT_MODEL.md)

## Good and bad habits

| Avoid | Prefer |
|---|---|
| Giving the same agent usnpw and a shell | Connecting usnpw to an agent that cannot read your files or clipboard |
| Leaving the files in the folder | Saving the password, then deleting its file |
| Asking for several passwords at once with the clipboard | Asking for one at a time, or using a folder: each password replaces the one before |

Previous: [Encrypted export](ENCRYPTED_EXPORT.md) · Next: [Architecture](ARCHITECTURE.md)
