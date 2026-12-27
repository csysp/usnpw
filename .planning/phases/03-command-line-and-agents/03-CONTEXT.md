# Phase 3: Command line and agents - Context

**Status:** Ready for planning

<domain>
Rust `usnpw` command with every existing Python command and flag, new generation options, JSON output, clipboard copy, and an MCP server for AI agents. Packaging and releases stay in Phase 6.
</domain>

<decisions>
- Agents never receive a generated secret. The person starting the server picks the clipboard (default) or a private folder; no tool argument can change it. The owner has not confirmed this; it is the recommended default and can be loosened later.
- Agents cannot request a secret below 75 bits. Otherwise injected text could ask for a one-character password.
- The protocol layer is written here, without the official SDK, because the SDK brings an async runtime and networking code. It serves 2026-07-28 and, through the `initialize` handshake, 2025-11-25 and earlier.
- The server clears the clipboard and exits when its input closes, as the specification asks.
- Passphrases use the bundled 2,048-word BIP39 list: 11 bits a word, 7 words by default. No second word list to license.
- Class guarantees redraw the whole password until it qualifies. Placing characters by position would bias the result.
</decisions>
