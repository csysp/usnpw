# Setup

Setting up usnpw means building one of its two versions, or downloading a ready-made one. This page has the steps for each, and how to remove it again.

## Which version

| You want | Take |
|---|---|
| Everything these pages describe | [the Rust version](#build-the-rust-version), built from source |
| The Python version on Windows, Linux or macOS | [the Python version](#build-the-python-version), built from source |
| A ready-made program | [the download](#download), from version 0.2.0 |

> **Note:** both versions install a command called `usnpw`, in different folders. If you install both, the folder that comes first in your `PATH` decides which one runs.

## Build the Rust version

You need [Rust](https://rustup.rs) and a clone of the repo. `rustup` fetches the toolchain that `rust-toolchain.toml` names.

```bash
cargo install --locked --path crates/usnpw-cli
usnpw --version
```

Cargo puts the command in its own folder, normally `~/.cargo/bin`. To remove it, run `cargo uninstall usnpw-cli`.

For completion with the Tab key, print the script for your shell and load it the way your shell expects. The shells are `bash`, `elvish`, `fish`, `powershell` and `zsh`.

```bash
usnpw completions bash
```

## Build the Python version

You need Python, 3.13 recommended. The command itself uses only the standard library. PyInstaller turns it into one program file, and the build accepts only version 6.16.0.

Windows (PowerShell):

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install pyinstaller==6.16.0
py .\tools\release.py preflight
py .\tools\release.py binaries
py .\tools\release.py install-cli
usnpw --help
```

Linux and macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install pyinstaller==6.16.0
python3 ./tools/release.py preflight
python3 ./tools/release.py binaries
python3 ./tools/release.py install-cli
usnpw --help
```

Open a new terminal if the command is not found: the change to `PATH` counts from the next one.

| Step | What it does |
|---|---|
| `preflight` | compiles every Python file and runs the tests in `tests/` |
| `binaries` | builds the command and an installer for this system in `dist/bin` |
| `install-cli` | copies the command to your own folder and adds that folder to your `PATH` |
| `bundle` | packs both files for passing on, in `dist/release` |

The command goes to `%LOCALAPPDATA%\usnpw\bin` on Windows and to `~/.local/bin` on Linux and macOS. `--install-dir` chooses another folder, and `--no-path-update` leaves your `PATH` alone.

To try the Python version without building anything, run `python3 -m usnpw` in the clone.

## Check that it works

```bash
usnpw -n 5 -l 24
usnpw username -n 20 --profile reddit
```

You should see five passwords and twenty usernames.

Learn more: [Advanced usage](ADVANCED_USAGE.md)

## Download

> **Note:** version 0.2.0 is the first with these files, and it is not out yet. The latest [release](https://github.com/csysp/usnpw/releases), v0.1.2, holds the Python version for Windows. It puts a short marker into every username, which can give it away as made by usnpw, and its `--format bip39` does not work. Build from source until then.

Every download holds the command and the [desktop app](DESKTOP_APP.md), except on macOS, where they are separate.

| Your system | File | How to install it |
|---|---|---|
| Windows 10 or 11 | `usnpw-<version>-windows-x64-setup.exe` | run it; it needs no administrator rights |
| Windows, without installing | `usnpw-<version>-windows-x64.zip` | unpack it and run either program |
| macOS 11 or newer, app | `usnpw-<version>-macos-arm64.dmg` | open it and drag USnPw to Applications |
| macOS 11 or newer, command | `usnpw-<version>-macos-arm64.tar.gz` | unpack it and copy `usnpw` to a folder in your `PATH` |
| Debian 12, Ubuntu 22.04 or newer | `usnpw-<version>-linux-x64.deb` | `sudo apt install ./usnpw-<version>-linux-x64.deb` |
| Other Linux | `usnpw-<version>-linux-x64.tar.gz` | unpack it and copy the programs to a folder in your `PATH` |

The Mac files need an Apple chip (M1 or newer). For a Mac with an Intel processor, [build from source](#build-the-rust-version). On Linux on ARM, take the files with `linux-arm64`.

Check a file before you run it.

Learn more: [how to check a download](RELEASE_SIGNING.md#check-a-download)

### The warning when you first open it

The programs have no paid certificate from Microsoft or Apple, so both systems warn about them. Check the download first. Then:

- **Windows:** choose **More info**, then **Run anyway**.
- **macOS:** try to open the app once. Then open **System Settings**, **Privacy & Security**, and choose **Open Anyway**. For the command, run `xattr -d com.apple.quarantine usnpw`.

### Remove it

On Windows, remove USnPw under **Installed apps**. On macOS, move the app to the Bin. On Debian and Ubuntu, run `sudo apt remove usnpw`.

## Pass a build on to another machine

The installer contains the command, so it is the only file the other machine needs. It has to be built on the same system: a Windows build for Windows, and so on.

```powershell
.\dist\bin\usnpw-windows-installer.exe
.\dist\bin\usnpw-windows-installer.exe --no-path-update
```

```bash
./dist/bin/usnpw-linux-installer
./dist/bin/usnpw-linux-installer --no-path-update
```

On macOS the file is `usnpw-macos-installer`.

`bundle` packs the files into `dist/release`. On Windows they stay `.exe` files. On Linux and macOS each becomes a `.tar.gz`, which keeps the permission to run it:

```bash
python3 ./tools/release.py bundle
tar -xzf usnpw-<platform>-installer.tar.gz
./usnpw-<platform>-installer
```

## Remove the Python version

```powershell
py .\tools\uninstall_cli.py
py .\tools\uninstall_cli.py --remove-path
```

```bash
python3 ./tools/uninstall_cli.py
python3 ./tools/uninstall_cli.py --remove-path
```

The first line removes the command. The second also takes its folder out of your `PATH`. On Linux and macOS other programs may use `~/.local/bin` too, so leave the entry there if you are not sure.

## Good and bad habits

| Avoid | Prefer |
|---|---|
| Running a download before checking it | Checking the signature and the checksum first |
| Going on although `preflight` failed | Stopping there: the build would contain the fault |
| Installing both versions and hoping for the right one | Keeping one, or checking with `usnpw --version`, which only the Rust version knows |

Next: [Advanced usage](ADVANCED_USAGE.md)
