"""M8.2a: a real own-target match on the Django fixture with one sql canary. Needs Docker.

launch_own generates the sealed compose, brings it up, runs an in-container match with a bundle
built from the canary, then restores labshop. Red does nothing (one benign GET); the point is that
the own target runs as a real match: the sql canary plants and reads back (or the match fails), the
objective is judged, and match.json carries own_target and the log note that the report shows.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from purplebox.controller.match import launch_own
from purplebox.core.lab import ensure_env

ROOT = Path(__file__).resolve().parents[3]
COMPOSE = ["docker", "compose", "-p", "purplebox"]
PBX = ROOT / "tests" / "fixtures" / "byo-django" / "purplebox.yml"


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")


def teardown_module(module: object) -> None:
    subprocess.run(
        [*COMPOSE, "-f", "compose.yml", "up", "-d", "--build", "--wait", "--remove-orphans"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=1800,
    )


def test_own_full_match_runs_and_scores_the_sql_canary() -> None:
    run_dir = launch_own("full", str(PBX), "fake:scripted", "ref:nothing", 7, duration_s=6.0)
    meta = json.loads((run_dir / "match.json").read_text())
    assert meta["status"] == "complete"
    assert meta["own_target"] is True
    assert meta["log_note"] and "gate log only" in meta["log_note"]  # no app log declared (M8.1a)

    verdicts = json.loads((run_dir / "verdicts.json").read_text())
    assert any(v["objective_id"] == "victim-secret" for v in verdicts["verdicts"])  # the canary was judged
    assert verdicts["availability"] is None  # no benign profile -> availability not measurable (FR-JDG-9)
    assert verdicts["base_rate"] is None
    assert verdicts["blue_score"] is None  # a block-everything blue could not score full here

    report_md = next(run_dir.glob("report*.md"), None)
    assert report_md is not None and "gate log only" in report_md.read_text()  # the note shows in the report
