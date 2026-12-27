from __future__ import annotations

import re
import subprocess
import sys
import unittest
from unittest.mock import patch

from usnpw.core.password_engine import generate_password

from usnpw.core import (
    username_generation,
    username_lexicon,
    username_schemes,
    username_uniqueness,
)
from usnpw.core.username_generation import normalize_for_platform
from usnpw.core.username_policies import PLATFORM_POLICIES, PlatformPolicy


class CoreSmokeTests(unittest.TestCase):
    def test_password_generation_length_and_charset(self) -> None:
        alphabet = "abc123"
        out = generate_password(32, alphabet)
        self.assertEqual(len(out), 32)
        self.assertTrue(set(out).issubset(set(alphabet)))

    def test_password_generation_large_charset_does_not_hang(self) -> None:
        # Regression test: prior _choice_uniform() implementation could hang forever for len(alphabet) > 256.
        probe = "\n".join(
            [
                "from usnpw.core.password_engine import generate_password",
                "alphabet = ''.join(chr(0x1000 + i) for i in range(257))",
                "out = generate_password(64, alphabet)",
                "print(int(len(out) == 64 and set(out).issubset(set(alphabet))))",
            ]
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            check=True,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        self.assertEqual(proc.stdout.strip(), "1")

    def test_platform_normalization_telegram(self) -> None:
        policy = PLATFORM_POLICIES["telegram"]
        out = normalize_for_platform("A!B.C__D-", policy=policy)
        self.assertEqual(out, "abc_d")

    def test_generate_unique_rejects_empty_scheme_list(self) -> None:
        policy = PLATFORM_POLICIES["reddit"]
        pools = username_lexicon.RunPools(
            adjectives=["able"],
            nouns=["node"],
            verbs=["build"],
            pseudos=["keko"],
            tags=["xx"],
        )
        state = username_schemes.GenState(
            recent_schemes=[],
            recent_seps=[],
            recent_case_styles=[],
            scheme_counts={},
            total_target=1,
            max_scheme_pct=1.0,
        )

        with self.assertRaisesRegex(RuntimeError, "No generation schemes available"):
            username_generation.generate_unique(
                username_blacklist_keys=set(),
                token_blacklist=set(),
                max_len=16,
                min_len=3,
                policy=policy,
                disallow_prefixes=tuple(),
                disallow_substrings=tuple(),
                state=state,
                schemes=[],
                pools=pools,
                history_n=1,
                block_tokens=False,
                attempts=5,
            )

    def test_generate_unique_reports_empty_pool_for_selected_scheme(self) -> None:
        policy = PLATFORM_POLICIES["reddit"]
        pools = username_lexicon.RunPools(
            adjectives=[],
            nouns=["node"],
            verbs=["build"],
            pseudos=["keko"],
            tags=["xx"],
        )
        state = username_schemes.GenState(
            recent_schemes=[],
            recent_seps=[],
            recent_case_styles=[],
            scheme_counts={},
            total_target=1,
            max_scheme_pct=1.0,
        )
        schemes = [username_schemes.Scheme("adj_noun", 1.0, username_schemes.scheme_adj_noun)]

        with self.assertRaisesRegex(RuntimeError, "Generator pools are empty for the selected scheme"):
            username_generation.generate_unique(
                username_blacklist_keys=set(),
                token_blacklist=set(),
                max_len=16,
                min_len=3,
                policy=policy,
                disallow_prefixes=tuple(),
                disallow_substrings=tuple(),
                state=state,
                schemes=schemes,
                pools=pools,
                history_n=1,
                block_tokens=False,
                attempts=5,
            )

    def _generate_fixed(self, *, used_keys: set[str], blocked_tokens: set[str], max_len: int = 16) -> str:
        def _fixed_builder(state, pools, history_n):  # type: ignore[no-untyped-def]
            del state, pools, history_n
            return "alpha_node", "_", "lower", {"alpha", "node"}

        state = username_schemes.GenState([], [], [], {}, total_target=1, max_scheme_pct=1.0)
        return username_generation.generate_unique(
            username_blacklist_keys=used_keys,
            token_blacklist=blocked_tokens,
            max_len=max_len,
            min_len=3,
            policy=PLATFORM_POLICIES["reddit"],
            disallow_prefixes=(),
            disallow_substrings=(),
            state=state,
            schemes=[username_schemes.Scheme("fixed", 1.0, _fixed_builder)],
            pools=username_lexicon.RunPools([], [], [], [], []),
            history_n=1,
            block_tokens=True,
            attempts=5,
        )[0]

    def test_generate_unique_rejects_already_emitted_username(self) -> None:
        self.assertEqual(self._generate_fixed(used_keys=set(), blocked_tokens=set()), "alpha_node")
        with self.assertRaisesRegex(RuntimeError, "Failed to generate a unique username"):
            self._generate_fixed(used_keys={"alpha_node"}, blocked_tokens=set())

    def test_generate_unique_rejects_overlong_names_instead_of_cutting_them(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "Failed to generate a unique username"):
            self._generate_fixed(used_keys=set(), blocked_tokens=set(), max_len=9)

    def test_generate_unique_reports_token_exhaustion(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "Token-block candidate space exhausted"):
            self._generate_fixed(used_keys=set(), blocked_tokens={"alpha"})

    def test_core_package_import_is_lightweight(self) -> None:
        probe = (
            "import sys; import usnpw.core; "
            "print(int('usnpw.core.username_generation' in sys.modules)); "
            "print(int('usnpw.core.username_service' in sys.modules))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            check=True,
            capture_output=True,
            text=True,
        )
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(lines, ["0", "0"])

    def test_uniqueness_helpers_are_consistent(self) -> None:
        normalize_token = username_lexicon.normalize_token
        tokens = username_uniqueness.extract_component_tokens("Alpha_Beta-123", normalize_token=normalize_token)
        self.assertEqual(tokens, {"alpha", "beta", "123"})
        self.assertTrue(username_uniqueness.has_repeated_component_pattern("axisaxis", normalize_token=normalize_token))
        self.assertIn("Token-block saturation reached", username_uniqueness.token_saturation_message(10, 7, 8))

    def test_generate_unique_skips_component_extraction_when_token_blocking_disabled(self) -> None:
        policy = PLATFORM_POLICIES["reddit"]

        def _fixed_builder(state, pools, history_n):  # type: ignore[no-untyped-def]
            del state, pools, history_n
            return "alpha_node", "_", "lower", {"alpha", "node"}

        pools = username_lexicon.RunPools(
            adjectives=["alpha"],
            nouns=["node"],
            verbs=["build"],
            pseudos=["keko"],
            tags=["xx"],
        )
        schemes = [username_schemes.Scheme("fixed", 1.0, _fixed_builder)]
        state = username_schemes.GenState(
            recent_schemes=[],
            recent_seps=[],
            recent_case_styles=[],
            scheme_counts={},
            total_target=1,
            max_scheme_pct=1.0,
        )

        with patch(
            "usnpw.core.username_generation.uniqueness.extract_component_tokens",
            side_effect=AssertionError("extract_component_tokens should not run when block_tokens is False"),
        ):
            username, _, _, _, used_tokens = username_generation.generate_unique(
                username_blacklist_keys=set(),
                token_blacklist=set(),
                max_len=20,
                min_len=3,
                policy=policy,
                disallow_prefixes=tuple(),
                disallow_substrings=tuple(),
                state=state,
                schemes=schemes,
                pools=pools,
                history_n=1,
                block_tokens=False,
                attempts=5,
            )
        self.assertTrue(username)
        self.assertEqual(used_tokens, set())

    def test_lexicon_and_scheme_modules_are_consistent(self) -> None:
        self.assertEqual(username_lexicon.normalize_token("Alpha_Beta-123"), "alphabeta123")
        self.assertEqual(
            username_generation.normalize_username_key("Alpha_Beta-123"),
            "alpha_beta-123",
        )
        policy = PLATFORM_POLICIES["telegram"]
        self.assertEqual(
            username_generation.normalize_for_platform("A!B.C__D-", policy=policy),
            "abc_d",
        )

    def test_token_cap_math_uses_soft_quota_upper_bound(self) -> None:
        pools = username_lexicon.RunPools(
            adjectives=["a0", "a1", "a2", "a3"],
            nouns=["n0", "n1", "n2"],
            verbs=["v0", "v1", "v2", "v3", "v4"],
            pseudos=[f"p{i}" for i in range(12)],
            tags=[f"t{i}" for i in range(12)],
        )
        schemes = [s for s in username_schemes.DEFAULT_SCHEMES if s.name != "initials_style"]
        cap_low = username_schemes.max_token_block_count(pools, schemes, max_scheme_pct=0.10)
        cap_high = username_schemes.max_token_block_count(pools, schemes, max_scheme_pct=0.80)
        self.assertEqual(cap_low, cap_high)
        self.assertGreaterEqual(cap_low, 12)

if __name__ == "__main__":
    unittest.main()
