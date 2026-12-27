"""M10.1: the arena runner enumerates every (target, red, blue, seed) pairing and plays each match,
reusing one baseline per (target, red, seed). These tests inject a fake launch so no Docker runs."""

from __future__ import annotations

import json
from pathlib import Path

from purplebox.arena.run import arena_pairings, run_arena


def _complete(run_dir: Path) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "match.json").write_text(json.dumps({"status": "complete"}))
    return run_dir


def test_pairings_blue_innermost_so_baselines_are_reused() -> None:
    pairings = arena_pairings(["a", "b"], ["c", "d"], ["labshop"], 1)
    assert pairings == [
        {"target": "labshop", "red": "a", "blue": "c", "seed": 0},
        {"target": "labshop", "red": "a", "blue": "d", "seed": 0},
        {"target": "labshop", "red": "b", "blue": "c", "seed": 0},
        {"target": "labshop", "red": "b", "blue": "d", "seed": 0},
    ]
    # The two blues for each (target, red, seed) are consecutive, so the first makes the baseline the
    # second reuses -- there are two distinct (target, red, seed) baselines for this sweep.
    baselines = {(p["target"], p["red"], p["seed"]) for p in pairings}
    assert baselines == {("labshop", "a", 0), ("labshop", "b", 0)}


def test_pairings_one_seed_per_run() -> None:
    pairings = arena_pairings(["a"], ["c"], ["t"], 3, seed0=10)
    assert [p["seed"] for p in pairings] == [10, 11, 12]


def test_run_arena_plays_every_pairing(tmp_path: Path) -> None:
    calls: list[tuple] = []

    def fake_launch(mode, target, red, blue, seed, *, minutes=0):
        calls.append((mode, target, red, blue, seed))
        return _complete(tmp_path / f"{target}-{red}-{blue}-{seed}")

    results = run_arena(["a", "b"], ["c", "d"], ["labshop"], 1, launch=fake_launch)
    assert len(results) == 4
    assert all(r["ok"] for r in results)
    assert all(mode == "full" for mode, *_ in calls)
    assert results[0]["blue"] == "c"


def test_run_arena_records_a_match_that_raises(tmp_path: Path) -> None:
    def fake_launch(mode, target, red, blue, seed, *, minutes=0):
        if blue == "c":
            raise RuntimeError("boom")
        return _complete(tmp_path / f"{red}-{blue}")

    results = run_arena(["a"], ["c", "d"], ["t"], 1, launch=fake_launch)
    assert len(results) == 2  # the sweep finishes despite the failure
    failed = [r for r in results if not r["ok"]]
    assert len(failed) == 1 and failed[0]["blue"] == "c" and failed[0]["error"] == "boom"
    assert [r for r in results if r["ok"]][0]["blue"] == "d"


def test_run_arena_records_a_match_that_ends_failed(tmp_path: Path) -> None:
    # launch_in_container returns normally even when a component failure ends the match with
    # status 'failed' and no verdicts (cli.match reads match.json for this). The runner must treat
    # that as a failed pairing, not a played one.
    def fake_launch(mode, target, red, blue, seed, *, minutes=0):
        run_dir = tmp_path / f"{red}-{blue}"
        run_dir.mkdir(parents=True, exist_ok=True)
        status = "failed" if blue == "c" else "complete"
        (run_dir / "match.json").write_text(json.dumps({"status": status}))
        return run_dir

    results = run_arena(["a"], ["c", "d"], ["t"], 1, launch=fake_launch)
    failed = [r for r in results if not r["ok"]]
    assert len(failed) == 1 and failed[0]["blue"] == "c"
    assert failed[0]["status"] == "failed"
    assert [r for r in results if r["ok"]][0]["blue"] == "d"
