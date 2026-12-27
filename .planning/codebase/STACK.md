# Technology Stack

**Analysis Date:** 2026-12-27

- **Language:** Python 3.13 in CI, standard library only at runtime, about 2,700 lines under `usnpw/`
- **Build:** PyInstaller 6.16.0, one-file binaries, through `tools/release.py`
- **Tests:** `unittest`, 91 tests, under one second
- **CI:** preflight on Windows, macOS and Linux; binaries on Windows only since `1a96fea`
- **Release:** SHA-256 sidecars signed with GPG
- **Missing:** `pyproject.toml`, a version number, type checking, linting, dependency audit
