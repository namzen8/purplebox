"""Deriving per-purpose values from one match seed (M2.2, FR-ARN-4).

Everything a match varies by seed -- flags, benign traffic, session ids, later target mutation --
comes from an HMAC-SHA-256 of the seed keyed by a purpose label. Because each purpose uses a
different label, values derived for one purpose reveal nothing about another: knowing the benign
traffic cannot help guess the flags.
"""

from __future__ import annotations

import hashlib
import hmac

_SEP = b"\x1f"  # unit separator: keeps label and parts from running together


def derive(seed: int, label: str, *parts: str) -> bytes:
    """A 32-byte value from the match seed, the purpose label and any extra parts."""
    key = str(int(seed)).encode()
    message = _SEP.join(segment.encode() for segment in (label, *parts))
    return hmac.new(key, message, hashlib.sha256).digest()
