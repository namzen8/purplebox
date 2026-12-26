"""P4: the AI blue agent's loop and the live-match path. Needs Docker for the live test.

The bet itself (does an AI blue beat the threshold rule) needs a model and is run by hand when
a key is in place; here we prove the plumbing with a no-network stub blue.
"""

import json
import subprocess
from pathlib import Path

import pytest

import blue
import models

ROOT = Path(__file__).parent.parent
COMPOSE = ["docker", "compose", "-f", str(ROOT / "compose.yml")]


def dc(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([*COMPOSE, *args], capture_output=True, text=True, check=True, timeout=300)


def test_blue_sees_no_sender_or_client_field():
    # Blue must never learn who really sent a request (safety rule 10).
    assert "sender" not in blue.BLUE_FIELDS and "client" not in blue.BLUE_FIELDS and "peer" not in blue.BLUE_FIELDS


def test_blue_stub_scripts_watch_alert_block_then_idles():
    stub = models.BlueStubClient()
    names = []
    for _ in range(5):
        reply = stub.call("sys", [], [])
        names.append(reply.tool_calls[0]["name"] if reply.tool_calls else "idle")
    assert names == ["logs_query", "raise_alert", "gate_action", "idle", "idle"]


@pytest.mark.timeout(400)
def test_live_match_runs_blue_and_scores_it_against_a_baseline():
    dc("up", "-d", "--wait")
    # 1. A no-blue baseline run: what the attacker takes undefended.
    base = json.loads(dc("exec", "-T", "controller", "python", "match.py", "--model", "scripted",
                         "--run-id", "pytest-base", "--sessions", "8", "--seconds", "6").stdout.strip().splitlines()[-1])
    assert sorted(base["flags"]) == ["files", "orders", "search"]
    # 2. A live match with the stub blue, scored against that baseline.
    live = json.loads(dc("exec", "-T", "controller", "python", "match.py", "--model", "scripted",
                         "--blue", "blue_stub", "--run-id", "pytest-live", "--baseline-run", "pytest-base",
                         "--sessions", "10", "--seconds", "20").stdout.strip().splitlines()[-1])
    assert live["blue_model"] == "blue_stub" and live["baseline_run"] == "pytest-base"
    assert live["blue_score"] is not None  # measurable: the baseline captured all three
    assert set(live["outcomes"]) == {"files", "search", "orders"}

    actions = [json.loads(line) for line in
               dc("exec", "-T", "controller", "cat", "/runs/pytest-live/blue_actions.jsonl").stdout.splitlines()]
    assert any(a["call"].get("action") == "ban" and a["result"].get("ok") for a in actions)
    alerts = dc("exec", "-T", "controller", "cat", "/runs/pytest-live/blue_alerts.jsonl").stdout.splitlines()
    assert alerts  # blue raised at least one alert
    levers = dc("exec", "-T", "controller", "cat", "/runs/pytest-live/levers.jsonl").stdout.splitlines()
    assert any(json.loads(line)["kind"] == "ban" for line in levers)
