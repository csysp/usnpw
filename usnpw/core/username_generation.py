from __future__ import annotations

from typing import List, Set, Tuple

from usnpw.core import username_lexicon as lexicon
from usnpw.core import username_schemes as schemes_mod
from usnpw.core import username_uniqueness as uniqueness
from usnpw.core.username_policies import PlatformPolicy

TOKEN_BLOCK_EXHAUSTION_ERROR = "Token-block candidate space exhausted within attempt budget."
UNIQUE_ATTEMPT_BUDGET_ERROR = (
    "Failed to generate a unique username within attempt budget. "
    "Try increasing --max-len, lowering --min-len, or relaxing constraints."
)


def _normalized_disallow_filters(
    policy: PlatformPolicy,
    disallow_prefixes: Tuple[str, ...],
    disallow_substrings: Tuple[str, ...],
) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    if policy.case_insensitive:
        prefixes = tuple(p.lower() for p in disallow_prefixes if p)
        subs = tuple(sub.lower() for sub in disallow_substrings if sub)
    else:
        prefixes = tuple(p for p in disallow_prefixes if p)
        subs = tuple(sub for sub in disallow_substrings if sub)
    return prefixes, subs


def _violates_disallow_filters(value: str, prefixes: Tuple[str, ...], subs: Tuple[str, ...]) -> bool:
    if any(value.startswith(p) for p in prefixes):
        return True
    if any(sub in value for sub in subs):
        return True
    return False


def normalize_for_platform(u: str, policy: PlatformPolicy, max_len: int) -> str:
    if policy.lowercase:
        u = u.lower()
    u = policy.disallow_re.sub("", u)
    if policy.collapse_re:
        u = policy.collapse_re.sub(lambda m: m.group(0)[0], u)
    if policy.trim_chars:
        u = u.strip(policy.trim_chars)
    u = u[:max_len]
    # Truncation can expose trailing separators again (e.g., "name.part" -> "name.").
    if policy.trim_chars:
        u = u.strip(policy.trim_chars)
    return u


def normalize_username_key(s: str, case_insensitive: bool = True) -> str:
    s = s.strip()
    if case_insensitive:
        return s.lower()
    return s


def generate_unique(
    username_blacklist_keys: Set[str],
    token_blacklist: Set[str],
    max_len: int,
    min_len: int,
    policy: PlatformPolicy,
    disallow_prefixes: Tuple[str, ...],
    disallow_substrings: Tuple[str, ...],
    state: schemes_mod.GenState,
    schemes: List[schemes_mod.Scheme],
    pools: lexicon.RunPools,
    history_n: int,
    block_tokens: bool,
    attempts: int = 80_000,
) -> Tuple[str, str, str, str, Set[str]]:
    if not schemes:
        raise RuntimeError("No generation schemes available for username generation.")

    prefixes, subs = _normalized_disallow_filters(policy, disallow_prefixes, disallow_substrings)

    saw_token_conflict = False

    for _ in range(attempts):
        scheme = schemes_mod.pick_scheme(state, schemes)
        try:
            raw_u, sep_used, case_style_used, tokens_used = scheme.builder(state, pools, history_n)
        except IndexError as exc:
            raise RuntimeError(
                "Generator pools are empty for the selected scheme; cannot build username candidate."
            ) from exc

        u = normalize_for_platform(raw_u, policy=policy, max_len=max_len)
        if not u or len(u) < min_len:
            continue
        if uniqueness.has_repeated_component_pattern(u, normalize_token=lexicon.normalize_token):
            continue

        ul = u.lower() if policy.case_insensitive else u

        if _violates_disallow_filters(ul, prefixes, subs):
            continue
        u_key = normalize_username_key(u, case_insensitive=policy.case_insensitive)
        if u_key in username_blacklist_keys:
            continue

        # Block reusable component tokens (optional, but recommended)
        if block_tokens:
            comp_toks = uniqueness.extract_component_tokens(u, normalize_token=lexicon.normalize_token)
            # include builder's internal tokens + extracted tokens
            all_toks = set(tokens_used) | comp_toks
            # if ANY token already blacklisted, reject
            if any(t in token_blacklist for t in all_toks if t):
                saw_token_conflict = True
                continue
        else:
            all_toks = set()

        state.push(scheme.name, sep_used, case_style_used, history_n)
        return u, scheme.name, sep_used, case_style_used, all_toks

    # Tokens are checked last, so a conflict means every other constraint was satisfiable.
    if saw_token_conflict:
        raise RuntimeError(TOKEN_BLOCK_EXHAUSTION_ERROR)

    raise RuntimeError(UNIQUE_ATTEMPT_BUDGET_ERROR)


__all__ = [
    "TOKEN_BLOCK_EXHAUSTION_ERROR",
    "UNIQUE_ATTEMPT_BUDGET_ERROR",
    "normalize_for_platform",
    "normalize_username_key",
    "generate_unique",
]
