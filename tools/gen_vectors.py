#!/usr/bin/env python3
"""Write the test vectors that hold the Rust core to the Python reference.

Crockford Base32 is the exception: the Rust core follows the published definition,
and the Python version keeps its older output, which pads on the right.

Usage: python tools/gen_vectors.py [--check]
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from usnpw.core import password_engine as engine
from usnpw.core import username_lexicon as lexicon
from usnpw.core.username_generation import normalize_for_platform
from usnpw.core.username_policies import PLATFORM_POLICIES

VECTORS = ROOT / "crates" / "usnpw-core" / "tests" / "vectors.tsv"
HASHES = ("sha256", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s")
NAMES = ("A!B.C__D-", "-Lead.Trail_", "a_.-b", "x..y", "MiXeD_Case-Name", "no9digits0", "__", "a_!_b", "Plain")


def _inputs() -> list[bytes]:
    fixed = [b"\x00", b"\xff", b"\x00\x00\x01", b"\x00" * 16, b"\xff" * 32, bytes(range(1, 17))]
    varied = [hashlib.shake_256(str(n).encode()).digest(n) for n in (1, 2, 3, 4, 5, 7, 8, 16, 20, 24, 28, 31, 32, 33, 64, 257)]
    return fixed + varied


def _crockford(data: bytes, check: bool) -> str:
    """Crockford's definition: encode an integer, with its value modulo 37 as the check symbol."""
    symbols = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U"
    value = int.from_bytes(data, "big")
    length = (len(data) * 8 + 4) // 5
    text = "".join(symbols[value >> 5 * i & 31] for i in reversed(range(length)))
    return text + symbols[value % 37] if check else text


def _encode(data: bytes, name: str) -> str:
    if name in ("crock32", "crock32check"):
        return _crockford(data, check=name == "crock32check")
    return engine.encode_bytes_by_name(data, name)


def build() -> str:
    rows: list[tuple[str, ...]] = []
    for data in _inputs():
        for name in engine.OUT_ENC_CHOICES:
            rows.append(("encode", name, data.hex(), _encode(data, name)))
        for name in HASHES:
            rows.append(("hash", name, data.hex(), hashlib.new(name, data).hexdigest()))
    words = engine.load_bip39_wordlist(engine.BIP39_DEFAULT_WORDLIST)
    for data in _inputs():
        if len(data) in (16, 24, 32):
            with patch.object(engine, "secure_random_bytes", return_value=data):
                rows.append(("bip39", "", data.hex(), engine.bip39_mnemonic(len(data) * 3 // 4, words)))
    for name, policy in PLATFORM_POLICIES.items():
        rows.append(("platform", name, str(policy.min_len), str(policy.max_len)))
        rows.extend(("normalize", name, raw, normalize_for_platform(raw, policy)) for raw in NAMES)
    for size, pad in ((0, ""), (1, ""), (4, ""), (4, "="), (5, "="), (99, "")):
        rows.append(("group", f"{size}{pad}", "0123456789", engine.group_string("0123456789", size, "-", pad)))
    for name, pool in (
        ("adjectives", lexicon.ADJ_CORE),
        ("nouns", lexicon.NOUN_CORE),
        ("verbs", lexicon.VERB_CORE),
        ("syllables", lexicon.SYLLABLES_EXT),
    ):
        text = "".join(f"{word}\n" for word in lexicon.dedupe_keep_order(pool))
        rows.append(("lexicon", name, "", hashlib.sha256(text.encode()).hexdigest()))
    return "".join("\t".join(row) + "\n" for row in rows)


def main() -> int:
    content = build()
    if "--check" in sys.argv[1:]:
        if VECTORS.read_text(encoding="utf-8") != content:
            print(f"{VECTORS} is out of date; run python tools/gen_vectors.py", file=sys.stderr)
            return 1
        return 0
    VECTORS.write_text(content, encoding="utf-8", newline="\n")
    print(f"wrote {VECTORS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
