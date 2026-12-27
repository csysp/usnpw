from __future__ import annotations

import re
from typing import Callable, Set

_RE_IMMEDIATE_REPEAT = re.compile(r"([a-z0-9]{3,10})\1")
_RE_COMPONENT_SPLIT = re.compile(r"[._-]+")


def extract_component_tokens(username: str, *, normalize_token: Callable[[str], str]) -> Set[str]:
    """
    Split by separators and normalize pieces.
    This helps prevent reusing recognizable component tokens across runs.
    """
    parts = _RE_COMPONENT_SPLIT.split(username)
    toks = set()
    for p in parts:
        t = normalize_token(p)
        if t and len(t) >= 3:
            toks.add(t)
    return toks


def has_repeated_component_pattern(username: str, *, normalize_token: Callable[[str], str]) -> bool:
    """
    Reject obvious immediate repetition patterns that are easy to cluster.
    Examples: "axis_axis", "axisaxis", "token-token".
    """
    parts: list[str] = []
    for piece in _RE_COMPONENT_SPLIT.split(username):
        normalized = normalize_token(piece)
        if normalized:
            parts.append(normalized)
    for i in range(1, len(parts)):
        if parts[i] == parts[i - 1] and len(parts[i]) >= 3:
            return True

    compact = normalize_token(username)
    if len(compact) >= 6 and _RE_IMMEDIATE_REPEAT.search(compact):
        return True
    return False


def token_saturation_message(requested: int, generated: int, token_cap: int | None) -> str:
    suggested = max(1, int((token_cap or requested) * 0.82))
    cap_part = f"Computed token cap={token_cap}; " if token_cap is not None else ""
    return (
        "Token-block saturation reached before target count. "
        f"requested={requested}, generated={generated}. "
        f"{cap_part}try --count <= {suggested}, increase --pool-scale, "
        "or pass --allow-token-reuse."
    )


__all__ = [
    "extract_component_tokens",
    "has_repeated_component_pattern",
    "token_saturation_message",
]
