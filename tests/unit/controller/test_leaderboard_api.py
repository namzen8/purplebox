"""M10.4 (FR-DASH-5): the dashboard reads the leaderboard from the token-guarded /api/leaderboard, so
run data is never served as an open file (safety rule 9)."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from purplebox import __version__
from purplebox.arena.eligibility import target_version
from purplebox.controller.api import add_match_api
from purplebox.knowledge.index import knowledge_version
from purplebox.targets.check import resolve_target_dir
from purplebox.targets.loader import load_target

TOKEN = "test-token"


def _live_versions() -> dict[str, str]:
    # The versions build_data compares against, so the fixture run is eligible (not version-mismatched).
    return {
        "scoring": "v2",
        "knowledge": knowledge_version(),
        "purplebox": __version__,
        "target": target_version(load_target(resolve_target_dir("labshop"))),
    }


def _run(runs: Path, run_id: str) -> None:
    run = runs / run_id
    run.mkdir(parents=True)
    (run / "match.json").write_text(
        json.dumps(
            {
                "match_id": run_id,
                "mode": "full",
                "target": "labshop",
                "own_target": False,
                "warm_start": False,
                "memory_start": "empty",
                "red_stop_reason": "done",
                "blue_stop_reason": "",
                "models": {
                    "red": {"provider": "fake", "model": "scripted"},
                    "blue": {"provider": "ref", "model": "nothing"},
                },
                "versions": _live_versions(),
            }
        )
    )
    (run / "verdicts.json").write_text(
        json.dumps(
            {"scoring": {"version": "v2"}, "blue_score": 0.0, "red_score": 0.2, "cost_usd": {"red": 0.0, "blue": 0.0}}
        )
    )
    (run / "report.html").write_text("<html></html>")


def _client(runs: Path) -> TestClient:
    app = FastAPI()
    add_match_api(app, TOKEN, runs)
    return TestClient(app)


def test_leaderboard_needs_the_token(tmp_path):
    client = _client(tmp_path / "runs")
    assert client.get("/api/leaderboard").status_code == 401


def test_leaderboard_counts_an_eligible_run_with_the_token(tmp_path):
    runs = tmp_path / "runs"
    _run(runs, "labshop-s1-aaaa")
    client = _client(runs)
    res = client.get("/api/leaderboard", headers={"Authorization": f"Bearer {TOKEN}"})
    assert res.status_code == 200
    data = res.json()
    nothing = next(r for r in data["blue"] if r["model"] == "ref:nothing")
    assert nothing["runs"] == 1  # the eligible fixture run is actually counted, not just listed
    assert {r["model"] for r in data["blue"]} >= {f"ref:{n}" for n in ("nothing", "threshold", "fixed-path-alert")}
    assert data["red"][0]["model"] == "fake:scripted" and data["red"][0]["runs"] == 1
