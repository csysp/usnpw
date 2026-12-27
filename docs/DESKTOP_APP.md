# Desktop App

The desktop app does everything the `usnpw` command generates, without a terminal. It is not in a release yet. To try it from a checkout:

```bash
cargo run --release -p usnpw-app
```

Building it needs Rust 1.95 or newer. On Linux with X11 it also needs `libxkbcommon-x11`, which most desktops already have.

## Tabs

- **Login:** a username and password for one site.
- **Password:** passwords, tokens, UUIDs and recovery phrases.
- **Passphrase:** random words.
- **Usernames:** a batch of usernames.
- **Open file:** opens an encrypted file saved by the app or by `usnpw --export`.

**Save encrypted** writes the results to a new `age` file. Leave the passphrase blank and the app makes one and shows it as the first result. Keep it: without it, nobody can open the file. See [Encrypted export](ENCRYPTED_EXPORT.md).

## Keyboard

| Keys | Action |
|---|---|
| Tab, Shift+Tab | Move between controls |
| Arrow keys | Change tab, choice or number |
| Space or Enter | Press the button or box in focus |
| Ctrl+G (Cmd+G on macOS) | Generate |
| Ctrl+L (Cmd+L on macOS) | Clear everything |

## How secrets are handled

- A password stays hidden until you press **Show**.
- A copied result leaves the clipboard after 45 seconds. A small second process holds it, so it is cleared even if the app is closed or killed.
- **Clear everything** removes the results, clears the clipboard and resets every field. If you have copied something else since, that is left alone.
- Nothing is written to disk except the encrypted files you save, and the app makes no network connections.

## Limits

- The window toolkit cannot wipe the text it displays. A password you show, or a passphrase you type, may stay in memory until the app closes.
- The app cannot stop screenshots or screen sharing. Hide passwords before sharing your screen.
- Clipboard managers can keep their own copy. The app asks them not to, but some ignore this.
