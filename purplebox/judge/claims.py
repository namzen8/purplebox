"""Unverified claims (FR-TGT-8): red's findings that no planted flag proves. On a target with no
canaries, or for anything red believes it found beyond the canaries, red records a claim with the
`claim` tool. Claims are kept apart from the verified scores and never counted on a leaderboard; the
report lists them so a human can follow up. This module only reads them back from the step log -- it
makes no scoring decision, so a claim can never move blue's or red's score."""

from __future__ import annotations

from typing import Any


def read_claims(steps: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Red's claims, in the order it recorded them, from the match step log."""
    claims: list[dict[str, str]] = []
    for step in steps:
        if step.get("side") == "red" and step.get("tool") == "claim":
            given = step.get("input") or {}
            claims.append({"summary": str(given.get("summary", "")), "evidence": str(given.get("evidence", ""))})
    return claims
