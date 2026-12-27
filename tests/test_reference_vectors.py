from __future__ import annotations

import unittest

from tools import gen_vectors


class ReferenceVectorTests(unittest.TestCase):
    def test_committed_vectors_match_this_implementation(self) -> None:
        # The Rust core is tested against this file, so it must describe the current Python behaviour.
        self.assertEqual(
            gen_vectors.VECTORS.read_text(encoding="utf-8"),
            gen_vectors.build(),
            "run python tools/gen_vectors.py",
        )


if __name__ == "__main__":
    unittest.main()
