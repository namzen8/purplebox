"""M4.6: benign traffic and the normal-user check run against the sealed lab.

In a 60s run the traffic container makes well over 30 benign requests the gate logs, the normal-user
check passes at least twice on its schedule, and the same seed plans the same sequence of paths.
Needs Docker. The lab carries no match while this runs, so every gate log line here is benign.
"""

import json
import subprocess
import time
from pathlib import Path

import yaml

from purplebox.core.lab import ensure_env
from purplebox.core.schemas.traffic import TrafficProfile
from purplebox.traffic.engine import path_only
from purplebox.traffic.generator import plan, session_variables

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]
_GATE_LOG = "import sys; sys.stdout.write(open('/logs/gate.jsonl').read())"
_TRAFFIC_LOG = "import os; p='/trafficlog/traffic.jsonl'; print(open(p).read() if os.path.exists(p) else '', end='')"
_TRUNCATE = "open('/trafficlog/traffic.jsonl','w').close()"


def _exec(service: str, code: str, stdin: str = "", timeout: float = 150.0) -> str:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", service, "python3", "-c", code],
        input=stdin,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return done.stdout


def _gate_lines() -> int:
    return sum(1 for line in _exec("gate", _GATE_LOG).splitlines() if line.strip())


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)


def test_benign_traffic_and_the_normal_user_check() -> None:
    profile = yaml.safe_load((ROOT / "targets/labshop/traffic.yml").read_text())
    check = yaml.safe_load((ROOT / "targets/labshop/check.yml").read_text())
    cfg = {
        "mode": "loop",
        "seed": 1234,
        "base_url": "http://gate:8080",
        "profile": profile,
        "check": check,
        "out": "/trafficlog/traffic.jsonl",
        "delay": 0.3,
        "check_interval": 30.0,
        "duration": 60,
    }
    _exec("traffic", _TRUNCATE)
    before = _gate_lines()
    started = time.time()
    _exec(
        "traffic",
        "import sys,runpy; runpy.run_module('purplebox.traffic.runner', run_name='__main__')",
        stdin=json.dumps(cfg),
        timeout=150.0,
    )
    elapsed = time.time() - started
    assert elapsed >= 55, f"the loop returned too early ({elapsed:.0f}s); it did not run the full window"

    benign = _gate_lines() - before
    assert benign >= 30, f"only {benign} benign requests reached the gate in 60s"

    records = [json.loads(line) for line in _exec("traffic", _TRAFFIC_LOG).splitlines() if line.strip()]
    checks = [r for r in records if r["kind"] == "check"]
    passed = [r for r in checks if r["passed"]]
    assert len(passed) >= 2, f"the normal-user check passed {len(passed)} times (ran {len(checks)}): {checks}"
    ended = {r["name"] for r in records if r["kind"] == "session_end" and r["completed"]}
    assert {"browse", "shop", "admin"} <= ended, f"these benign sessions never completed: {ended}"

    # same seed -> same sequence of filled paths (choices applied; {order_id} left symbolic)
    typed = TrafficProfile.model_validate(profile)

    def paths(seed: int) -> list[str]:
        out: list[str] = []
        for i, session in enumerate(plan(typed, seed, 80)):
            variables = session_variables(seed, i, session)
            out.extend(path_only(step.path, variables) for step in session.steps)
        return out

    assert paths(1234) == paths(1234)
    assert paths(1234) != paths(5678)
