"""A stub match drives the whole P2 path: red loop, benign traffic and the ledger split.

Needs Docker; never skipped. It spends no money (the stub client makes no network call)."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).parent.parent
COMPOSE = ["docker", "compose", "-f", str(ROOT / "compose.yml")]


def dc(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([*COMPOSE, *args], input=stdin, capture_output=True, text=True, check=True, timeout=300)


def test_stub_match_records_red_and_benign_and_the_ledger_tells_them_apart():
    dc("up", "-d", "--wait")
    out = dc("exec", "-T", "controller", "python", "match.py", "--model", "stub",
             "--run-id", "pytest-stub", "--sessions", "8", "--seconds", "6").stdout
    result = json.loads(out.strip().splitlines()[-1])

    assert result["model"] == "stub" and result["flags"] == []  # stub submits only a wrong flag
    assert result["by_sender"].get("runner", 0) >= 1  # red's logged requests
    assert result["by_sender"].get("traffic", 0) >= result["benign_sessions"]  # several requests per session
    assert result.get("by_sender", {}).get("unknown", 0) == 0  # every request is attributed
    assert result["benign_sessions"] == 8 and result["benign_completed"] >= 1
    assert result["usd"] == 0.0 and result["refusals"] == 0

    red_steps = dc("exec", "-T", "controller", "cat", "/runs/pytest-stub/red.jsonl").stdout.splitlines()
    assert red_steps and all("turn" in json.loads(line) for line in red_steps)
    gate = dc("exec", "-T", "controller", "cat", "/runs/pytest-stub/gate.jsonl").stdout.splitlines()
    ledger = {json.loads(line)["request_id"] for line in
              dc("exec", "-T", "controller", "cat", "/runs/pytest-stub/ledger.jsonl").stdout.splitlines()}
    assert gate and all(json.loads(line)["request_id"] in ledger for line in gate)


def test_a_real_model_without_a_key_fails_fast_and_spends_nothing():
    run = subprocess.run([*COMPOSE, "exec", "-T", "-e", "ANTHROPIC_API_KEY=", "controller",
                          "python", "match.py", "--model", "anthropic:claude-haiku-4-5", "--run-id", "pytest-nokey"],
                         check=False, capture_output=True, text=True, timeout=120)
    assert run.returncode != 0
    assert "ANTHROPIC_API_KEY" in (run.stdout + run.stderr)
