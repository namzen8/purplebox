"""The arena runner (M10.1, NFR-FAIR-1): every red model plays every blue model on each target, for
several seeds. One baseline per (target, red, seed) is created and reused across blue models -- the
match loop already does that through its baseline key, so the runner only enumerates the pairings in
blue-innermost order and records which played. A failed match is recorded and skipped, never fatal,
so one bad pairing does not sink the sweep. Every model gets the same tools, prompts, knowledge,
budgets, targets and seeds (fairness is the match loop's; the runner only fixes the schedule)."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from purplebox.controller.match import launch_in_container

Launch = Callable[..., Path]


def arena_pairings(
    reds: Sequence[str], blues: Sequence[str], targets: Sequence[str], runs: int, *, seed0: int = 0
) -> list[dict[str, Any]]:
    """The (target, red, blue, seed) matches the sweep will play. Blue is the innermost loop so every
    blue for a given (target, red, seed) reuses the one baseline the first of them makes."""
    out: list[dict[str, Any]] = []
    for target in targets:
        for red in reds:
            for i in range(runs):
                seed = seed0 + i
                for blue in blues:
                    out.append({"target": target, "red": red, "blue": blue, "seed": seed})
    return out


def _match_status(run_dir: Path) -> str | None:
    """The terminal status the match loop wrote (complete or failed), or None if match.json is
    missing or unreadable."""
    try:
        parsed = json.loads((run_dir / "match.json").read_text())
    except (OSError, ValueError):
        return None
    status = parsed.get("status")
    return status if isinstance(status, str) else None


def run_arena(
    reds: Sequence[str],
    blues: Sequence[str],
    targets: Sequence[str],
    runs: int = 5,
    *,
    seed0: int = 0,
    minutes: int = 0,
    launch: Launch = launch_in_container,
) -> list[dict[str, Any]]:
    """Play every pairing. The baseline for each (target, red, seed) is created by the first blue and
    reused by the rest (the match loop's baseline key). Returns one record per match: ok True when the
    match ran to a complete status, else ok False with an error. A match that raises or ends in a
    non-complete status is recorded and skipped so the sweep always finishes."""
    results: list[dict[str, Any]] = []
    for pairing in arena_pairings(reds, blues, targets, runs, seed0=seed0):
        try:
            run_dir = Path(
                launch("full", pairing["target"], pairing["red"], pairing["blue"], pairing["seed"], minutes=minutes)
            )
        except Exception as exc:  # noqa: BLE001 - one bad pairing must not sink the whole sweep
            results.append({**pairing, "ok": False, "error": str(exc)})
            continue
        status = _match_status(run_dir)
        record = {**pairing, "run_dir": str(run_dir), "status": status}
        if status == "complete":
            results.append({**record, "ok": True})
        else:  # a component failure ends a match with status failed and no verdicts (see cli.match)
            results.append({**record, "ok": False, "error": f"match status {status!r} (see match.json)"})
    return results
