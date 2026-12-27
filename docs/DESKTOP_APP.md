# Desktop app

The desktop app is a window that generates everything the `usnpw` command can, without a terminal. Version 0.2.0 will be the first [download](SETUP.md#download) with it. To try it from a checkout:

```bash
cargo run --release -p usnpw-app
```

> **Note:** building it needs Rust 1.95 or newer. On Linux it also needs the fontconfig development files, such as `libfontconfig-dev` on Debian and Ubuntu. To run on X11 it needs `libxkbcommon-x11`, which most desktops already have.

## Tabs

| Tab | What it makes |
|---|---|
| Login | A username and password for one site |
| Password | Passwords, tokens, UUIDs and recovery phrases |
| Passphrase | Random words |
| Usernames | A batch of usernames |
| Open file | Nothing: it opens an encrypted file saved by the app or by `usnpw --export` |

**Save encrypted** writes the results to a new `age` file. Leave the passphrase blank and the app makes one and shows it as the first result. Keep it: without it, nobody can open the file.

Learn more: [Encrypted export](ENCRYPTED_EXPORT.md)

## Keyboard

| Keys | Action |
|---|---|
| Tab, Shift+Tab | Move between controls |
| Arrow keys | Move along the tabs, or change a choice or number |
| Space or Enter | Open the tab in focus, or press the button or box |
| Ctrl+G (Cmd+G on macOS) | Generate |
| Ctrl+L (Cmd+L on macOS) | Clear everything |

## How secrets are handled

- A password stays hidden until you press **Show**.
- A copied result leaves the clipboard after 45 seconds. A small second process holds it, so it is cleared even if the app is closed or killed.
- **Clear everything** removes the results, clears the clipboard and resets every field. If you have copied something else since, that is left alone.
- Nothing is written to disk except the encrypted files you save, and the app makes no network connections.

## What is not protected

- **Text on screen.** The window toolkit cannot wipe the text it displays. A password you show, or a passphrase you type, may stay in memory until the app closes.
- **Screenshots.** The app cannot stop screenshots or screen sharing. Hide passwords before sharing your screen.
- **Clipboard managers.** They can keep their own copy. The app asks them not to, but some ignore this.

Learn more: [Threat model](../THREAT_MODEL.md)

Previous: [Encrypted export](ENCRYPTED_EXPORT.md) · Next: [AI agents](AI_AGENTS.md)
