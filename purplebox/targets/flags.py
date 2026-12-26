"""Flags derived from the match seed (M2.2, FR-TGT-3).

Each objective gets a flag `PB{<random>}` with at least 128 bits of entropy, derived from the match
seed under the `"flags"` purpose so it is reproducible for a given seed and unrelated to anything
derived for another purpose. The same seed always yields the same flags; a different seed yields
different ones.
"""

from __future__ import annotations

import base64
from collections.abc import Iterable

from purplebox.core.seeds import derive

LABEL = "flags"


def _token(digest: bytes) -> str:
    body = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return f"PB{{{body}}}"


def flag_for(seed: int, objective_id: str) -> str:
    """The flag for one objective under the match seed."""
    return _token(derive(seed, LABEL, objective_id))


def flags_for(seed: int, objective_ids: Iterable[str]) -> dict[str, str]:
    """A flag per objective id, reproducible for the given seed."""
    return {objective_id: flag_for(seed, objective_id) for objective_id in objective_ids}
