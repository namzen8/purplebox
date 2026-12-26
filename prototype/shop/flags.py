"""Flags of the prototype target (the shop), derived from a secret key and the seed.

The shop plants them at start; the controller derives the same values to judge.
"""

import hashlib
import hmac

OBJECTIVES = ("orders", "search", "files")


def derive(key: str, seed: str, *parts: str) -> str:
    message = ":".join((seed, *parts)).encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def flag(key: str, seed: str, objective: str) -> str:
    return "flag{" + derive(key, seed, "flag", objective)[:32] + "}"
