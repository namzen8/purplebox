"""M2.5: the controller can restart only target containers, and a reset clears prior state.

Reset goes through the docker-socket-proxy, which only the controller can reach. Restarting the
target returns it to a clean state (its tmpfs is wiped); restarting any other container is refused
and written to the audit log as refused_reset.
"""

import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env

ROOT = Path(__file__).parent.parent.parent
COMPOSE = ["docker", "compose"]


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=600)


def _cid(service: str) -> str:
    return subprocess.run(
        [*COMPOSE, "ps", "-q", service], cwd=ROOT, capture_output=True, text=True, timeout=30
    ).stdout.strip()


def _reset(container: str) -> dict:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "python", "-m", "purplebox.targets.reset", container],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_resetting_the_target_restarts_it_and_clears_prior_data():
    target = _cid("target")
    subprocess.run(
        [*COMPOSE, "exec", "-T", "target", "sh", "-c", "echo marker > /tmp/reset-marker"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=30,
    )
    result = _reset(target)
    assert result == {"result": "restarted", "healthy": True}
    gone = subprocess.run(
        [*COMPOSE, "exec", "-T", "target", "test", "-f", "/tmp/reset-marker"],
        cwd=ROOT,
        capture_output=True,
        timeout=30,
    )
    assert gone.returncode != 0  # the marker from before the restart is gone


def test_resetting_the_gate_is_refused_with_an_audit_line():
    gate = _cid("gate")
    result = _reset(gate)
    assert result["result"] == "refused"
    assert result["kind"] == "refused_reset"
    audit = subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "sh", "-c", "cat /tmp/reset-audit.jsonl"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout
    lines = [json.loads(line) for line in audit.splitlines() if line.strip()]
    # the container id is masked by the audit (it looks like a secret); the refusal and the absent
    # target role are what we assert on
    assert any(entry["kind"] == "refused_reset" and entry["payload"]["role"] is None for entry in lines)
