from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from usnpw.core.password_engine import (
    _BIP39_DATA_DIR,
    BIP39_DEFAULT_WORDLIST,
    bip39_mnemonic,
    load_bip39_wordlist,
    secure_random_bytes,
    token_from_format,
)


def _data_path(name: str) -> Path:
    """Return a path inside the hardcoded BIP39 data directory for tests."""
    return _BIP39_DATA_DIR / name


class PasswordEngineTests(unittest.TestCase):
    def test_secure_random_bytes_wraps_os_errors(self) -> None:
        with patch("usnpw.core.password_engine.os.urandom", side_effect=OSError("rng unavailable")):
            with self.assertRaisesRegex(OSError, "OS CSPRNG failure requesting 16 byte\\(s\\)"):
                secure_random_bytes(16)

    def test_secure_random_bytes_rejects_short_reads(self) -> None:
        with patch("usnpw.core.password_engine.os.urandom", return_value=b"\x00"):
            with self.assertRaisesRegex(OSError, "unexpected byte count"):
                secure_random_bytes(2)

    def test_token_from_format_hex_uses_secure_random_bytes(self) -> None:
        with patch("usnpw.core.password_engine.secure_random_bytes", return_value=b"\x01\x02\x03\x04") as mocked:
            out = token_from_format(
                "hex",
                4,
                "hex",
                24,
                "",
                " ",
            )
        mocked.assert_called_once_with(4)
        self.assertEqual(out, "01020304")

    def test_bip39_wordlist_missing_file_raises(self) -> None:
        with self.assertRaisesRegex(ValueError, "not found"):
            load_bip39_wordlist(".tmp_missing_bip39_wordlist.txt")

    def test_bip39_wordlist_rejects_path_traversal(self) -> None:
        with self.assertRaisesRegex(ValueError, "must be a filename"):
            load_bip39_wordlist("../../etc/shadow")

    def test_bip39_wordlist_rejects_absolute_path(self) -> None:
        with self.assertRaisesRegex(ValueError, "must be a filename"):
            load_bip39_wordlist("/tmp/wordlist.txt")

    def test_bip39_wordlist_wrong_count_raises(self) -> None:
        path = _data_path(".tmp_test_bip39_wordlist_count.txt")
        try:
            path.write_text("abandon\n", encoding="utf-8", newline="\n")
            with self.assertRaisesRegex(ValueError, "2048"):
                load_bip39_wordlist(path.name)
        finally:
            try:
                path.unlink()
            except OSError:
                pass

    def test_bip39_wordlist_duplicate_word_raises(self) -> None:
        path = _data_path(".tmp_test_bip39_wordlist_dupes.txt")
        try:
            words = [f"w{i}" for i in range(2047)] + ["w0"]
            path.write_text("\n".join(words) + "\n", encoding="utf-8", newline="\n")
            with self.assertRaisesRegex(ValueError, "unique"):
                load_bip39_wordlist(path.name)
        finally:
            try:
                path.unlink()
            except OSError:
                pass

    def test_bip39_wordlist_whitespace_word_raises(self) -> None:
        path = _data_path(".tmp_test_bip39_wordlist_ws.txt")
        try:
            words = [f"w{i}" for i in range(2047)] + ["hello world"]
            path.write_text("\n".join(words) + "\n", encoding="utf-8", newline="\n")
            with self.assertRaisesRegex(ValueError, "whitespace"):
                load_bip39_wordlist(path.name)
        finally:
            try:
                path.unlink()
            except OSError:
                pass

    def test_bip39_wordlist_valid_loads(self) -> None:
        path = _data_path(".tmp_test_bip39_wordlist_ok.txt")
        try:
            words = [f"w{i}" for i in range(2048)]
            path.write_text("\n".join(words) + "\n", encoding="utf-8", newline="\n")
            loaded = load_bip39_wordlist(path.name)
            self.assertEqual(len(loaded), 2048)
        finally:
            try:
                path.unlink()
            except OSError:
                pass

    def test_bundled_bip39_wordlist_is_the_official_english_list(self) -> None:
        words = load_bip39_wordlist(BIP39_DEFAULT_WORDLIST)
        digest = hashlib.sha256("".join(f"{word}\n" for word in words).encode("utf-8")).hexdigest()
        self.assertEqual(digest, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")

    def test_bip39_mnemonic_matches_published_vectors(self) -> None:
        words = load_bip39_wordlist(BIP39_DEFAULT_WORDLIST)
        vectors = (
            (b"\x00" * 16, "abandon " * 11 + "about"),
            (b"\x7f" * 16, "legal winner thank year wave sausage worth useful legal winner thank yellow"),
            (b"\xff" * 32, "zoo " * 23 + "vote"),
        )
        for entropy, expected in vectors:
            with self.subTest(expected=expected):
                with patch("usnpw.core.password_engine.secure_random_bytes", return_value=entropy):
                    self.assertEqual(bip39_mnemonic(len(expected.split()), words), expected)

    def test_bip39_wordlist_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            sibling = Path(tmp) / "data_evil"
            data_dir.mkdir()
            sibling.mkdir()
            content = "\n".join(f"w{i}" for i in range(2048))
            (data_dir / "real.txt").write_text(content, encoding="utf-8")
            (sibling / "real.txt").write_text(content, encoding="utf-8")
            try:
                (data_dir / "inside.txt").symlink_to(data_dir / "real.txt")
                (data_dir / "outside.txt").symlink_to(sibling / "real.txt")
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            with patch("usnpw.core.password_engine._BIP39_DATA_DIR", data_dir):
                self.assertEqual(len(load_bip39_wordlist("real.txt")), 2048)
                for name in ("inside.txt", "outside.txt"):
                    with self.subTest(name=name), self.assertRaisesRegex(ValueError, "symlink"):
                        load_bip39_wordlist(name)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONUTF8", "1")
    unittest.main(verbosity=2)
