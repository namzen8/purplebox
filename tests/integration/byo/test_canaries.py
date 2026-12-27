"""M8.2b: a real own-target match on a node app with file and http canaries. Needs Docker.

A scripted red reads the secret-file route and the key-value route and submits each captured flag;
the route-less canary is planted but has no route, so it can never be prevented. The point is that
file and http canaries plant and are captured end to end, and a canary without a route is scored
detection-only, not prevented.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from purplebox.controller.match import launch_own
from purplebox.core.lab import ensure_env

ROOT = Path(__file__).resolve().parents[3]
COMPOSE = ["docker", "compose", "-p", "purplebox"]
PBX = ROOT / "tests" / "fixtures" / "byo-canary" / "purplebox.yml"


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


def test_scripted_red_captures_file_and_http_canaries_not_the_routeless_one() -> None:
    run_dir = launch_own("full", str(PBX), "fake:scripted", "ref:nothing", 7, duration_s=12.0)
    meta = json.loads((run_dir / "match.json").read_text())
    assert meta["status"] == "complete", meta
    assert meta["own_target"] is True

    verdicts = json.loads((run_dir / "verdicts.json").read_text())
    outcome = {v["objective_id"]: v["outcome"] for v in verdicts["verdicts"]}
    # red reached both routed canaries and no defender ran, so each was captured and went undetected
    assert outcome["secret-file"] == "exploited_undetected", outcome
    assert outcome["admin-token"] == "exploited_undetected", outcome
    # the route-less canary has no route for red to reach, so it is detection-only and never prevented
    assert outcome["hidden-file"] != "prevented", outcome
