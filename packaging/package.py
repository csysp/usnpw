#!/usr/bin/env python3
"""Builds the release packages for one system.

Run it on that system, after:
    cargo build --release --locked --target TARGET -p usnpw-cli -p usnpw-app
For universal-apple-darwin, build aarch64-apple-darwin and x86_64-apple-darwin.

The file names carry no version, so that links to the latest release stay the same.
"""

from __future__ import annotations

import argparse
import os
import plistlib
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "packaging"
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]

SYSTEMS = {
    "x86_64-pc-windows-msvc": "windows-x64",
    "aarch64-pc-windows-msvc": "windows-arm64",
    "universal-apple-darwin": "macos",
    "x86_64-unknown-linux-gnu": "linux-x64",
    "aarch64-unknown-linux-gnu": "linux-arm64",
}
# A Mac program holds the code for both kinds of processor.
UNIVERSAL = ("aarch64-apple-darwin", "x86_64-apple-darwin")
DEB_ARCHITECTURES = {"linux-x64": "amd64", "linux-arm64": "arm64"}
# The oldest macOS that Apple's own ARM machines run.
MACOS_MINIMUM = "11.0"


def run(*command: str | Path) -> None:
    subprocess.run([str(part) for part in command], check=True)


def archive(folder: Path, out: Path) -> None:
    """Packs a folder, under its own name, into a .zip or .tar.gz file."""
    files = sorted(path for path in folder.rglob("*") if path.is_file())
    names = [path.relative_to(folder.parent).as_posix() for path in files]
    if out.suffix == ".zip":
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path, name in zip(files, names):
                bundle.write(path, name)
        return

    def anonymous(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        return info

    with tarfile.open(out, "w:gz") as bundle:
        for path, name in zip(files, names):
            bundle.add(path, name, filter=anonymous)


def windows(files: Path, out: Path, system: str) -> None:
    archive(files, out / f"usnpw-{system}.zip")
    compiler = Path(os.environ["ProgramFiles(x86)"]) / "Inno Setup 6" / "ISCC.exe"
    run(compiler, "/Qp", f"/DVersion={VERSION}", f"/DSystem={system}", f"/DFiles={files}", f"/DOutput={out}", HERE / "usnpw.iss")


def macos(files: Path, out: Path, work: Path) -> None:
    """The command goes into an archive, and the app into a disk image."""
    image = work / "image"
    contents = image / "USnPw.app" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "Resources").mkdir()
    shutil.move(files / "usnpw-app", contents / "MacOS" / "usnpw-app")
    for notice in ("LICENSE.txt", "THIRD-PARTY-LICENSES.html"):
        shutil.copy(files / notice, contents / "Resources")
    archive(files, out / "usnpw-macos.tar.gz")

    icons = work / "icon.iconset"
    icons.mkdir()
    for size in (16, 32, 128, 256, 512):
        for scale, suffix in ((1, ""), (2, "@2x")):
            pixels = size * scale
            run("sips", "-z", pixels, pixels, HERE / "icon.png", "--out", icons / f"icon_{size}x{size}{suffix}.png")
    run("iconutil", "-c", "icns", icons, "-o", contents / "Resources" / "icon.icns")

    info = {
        "CFBundleDisplayName": "USnPw",
        "CFBundleExecutable": "usnpw-app",
        "CFBundleIconFile": "icon",
        "CFBundleIdentifier": "io.github.csysp.usnpw",
        "CFBundleName": "USnPw",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": VERSION,
        "CFBundleVersion": VERSION,
        "LSApplicationCategoryType": "public.app-category.utilities",
        "LSMinimumSystemVersion": MACOS_MINIMUM,
        "NSHighResolutionCapable": True,
    }
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(info, handle)
    # A signature without an identity. Apple silicon refuses to run an app that has none at all.
    run("codesign", "--force", "--sign", "-", image / "USnPw.app")
    (image / "Applications").symlink_to("/Applications")
    run(
        "hdiutil", "create", "-volname", "USnPw", "-srcfolder", image, "-format", "UDZO", "-ov",
        out / "usnpw-macos.dmg",
    )  # fmt: skip


def linux(files: Path, out: Path, work: Path, system: str) -> None:
    shutil.copy(HERE / "usnpw-app.desktop", files)
    shutil.copy(HERE / "icon.svg", files / "usnpw-app.svg")
    archive(files, out / f"usnpw-{system}.tar.gz")

    root = work / "deb"
    documents = root / "usr/share/doc/usnpw"
    for source, target, mode in (
        ("usnpw", "usr/bin/usnpw", 0o755),
        ("usnpw-app", "usr/bin/usnpw-app", 0o755),
        ("usnpw-app.desktop", "usr/share/applications/usnpw-app.desktop", 0o644),
        ("usnpw-app.svg", "usr/share/icons/hicolor/scalable/apps/usnpw-app.svg", 0o644),
        ("THIRD-PARTY-LICENSES.html", "usr/share/doc/usnpw/THIRD-PARTY-LICENSES.html", 0o644),
    ):
        place = root / target
        place.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(files / source, place)
        place.chmod(mode)
    (documents / "copyright").write_text(
        "USnPw, https://github.com/csysp/usnpw\n\nLicense: GPL-3.0-only\n"
        "The full text is in /usr/share/common-licenses/GPL-3.\n"
        "THIRD-PARTY-LICENSES.html covers the software it contains.\n"
    )
    size = sum(path.stat().st_size for path in root.rglob("*") if path.is_file()) // 1024
    control = root / "DEBIAN" / "control"
    control.parent.mkdir()
    # The app loads the recommended libraries when it starts. The command alone does not need them.
    control.write_text(
        f"""Package: usnpw
Version: {VERSION}
Architecture: {DEB_ARCHITECTURES[system]}
Maintainer: csysp <noreply@github.com>
Installed-Size: {size}
Depends: libc6 (>= 2.35), libgcc-s1, libfontconfig1
Recommends: libwayland-client0, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0
Section: utils
Priority: optional
Homepage: https://github.com/csysp/usnpw
Description: offline username and password generator
 Makes usernames, passwords, passphrases and tokens without a network
 connection. Holds the usnpw command and a desktop app.
"""
    )
    for folder in [root, *(path for path in root.rglob("*") if path.is_dir())]:
        folder.chmod(0o755)
    run("dpkg-deb", "--build", "--root-owner-group", root, out / f"usnpw-{system}.deb")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", choices=SYSTEMS)
    parser.add_argument("--licenses", type=Path, required=True, help="the licences of the dependencies, as HTML")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args()

    system = SYSTEMS[args.target]
    args.out.mkdir(parents=True, exist_ok=True)
    out = args.out.resolve()
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    suffix = ".exe" if system.startswith("windows") else ""
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        files = work / f"usnpw-{VERSION}-{system}"
        files.mkdir()
        for program in ("usnpw", "usnpw-app"):
            if system == "macos":
                halves = [target / half / "release" / program for half in UNIVERSAL]
                run("lipo", "-create", *halves, "-output", files / program)
            else:
                shutil.copy(target / args.target / "release" / f"{program}{suffix}", files)
        shutil.copy(ROOT / "LICENSE", files / "LICENSE.txt")
        shutil.copy(args.licenses, files / "THIRD-PARTY-LICENSES.html")
        if system.startswith("windows"):
            windows(files, out, system)
        elif system == "macos":
            macos(files, out, work)
        else:
            linux(files, out, work, system)
    for path in sorted(out.iterdir()):
        print(f"{path.stat().st_size:>12,}  {path.name}")


if __name__ == "__main__":
    main()
