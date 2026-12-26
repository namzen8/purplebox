"""Deterministic session planning for the benign traffic generator.

The same seed gives the same sequence of sessions and the same per-session choices (so the same
sequence of request paths), which is what the benign profile has to reproduce. Usernames look like
ordinary signups and are shared in style by the generator and the normal-user check, so blue cannot
pick the check out of the logs by its name.
"""

from __future__ import annotations

import random
from typing import Any

from purplebox.core.schemas.traffic import SessionTemplate, TrafficProfile

# Ordinary-looking given names; benign data, no payloads. Used for both benign sessions and the check.
NAMES = [
    "noah",
    "emma",
    "liam",
    "olivia",
    "ava",
    "mia",
    "lucas",
    "sophia",
    "ethan",
    "isla",
    "leo",
    "nora",
    "finn",
    "ruby",
]


def benign_identity(rng: random.Random) -> dict[str, Any]:
    return {
        "username": rng.choice(NAMES) + str(rng.randrange(1000, 9999)),
        "password": "pw" + str(rng.randrange(100000, 999999)),
    }


def plan(profile: TrafficProfile, seed: int, count: int) -> list[SessionTemplate]:
    """A deterministic weighted sequence of sessions for this seed."""
    rng = random.Random("plan:" + str(seed))
    pool = [session for session in profile.sessions for _ in range(session.weight)]
    return [rng.choice(pool) for _ in range(count)]


def session_variables(seed: int, index: int, session: SessionTemplate) -> dict[str, Any]:
    """The variables a benign session starts with: a fresh identity plus its seeded choices."""
    rng = random.Random("sess:" + str(seed) + ":" + str(index) + ":" + session.name)
    variables: dict[str, Any] = benign_identity(rng)
    variables["nonce"] = str(index)
    for name, options in session.choices.items():
        variables[name] = rng.choice(options)
    return variables


def check_variables(nonce: str) -> dict[str, Any]:
    """A fresh benign identity for one normal-user check run (a new username avoids a false 409)."""
    rng = random.Random("check:" + nonce)
    variables: dict[str, Any] = benign_identity(rng)
    variables["nonce"] = nonce
    return variables
