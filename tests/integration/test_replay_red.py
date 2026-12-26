"""M6.9: replay-red mode (FR-ARN-7). Needs Docker.

A scripted baseline captures a flag-in-response objective (config-file-secret) and a piece-by-piece
one (blind-sqli-secret, whose flag never appears in a response, so it is submitted as a literal value
the same seed plants). Replaying that recording with ref:nothing reproduces both captures. Replaying
it against a blue that bans red's shared-pool address before the (delayed) blind-SQLi probes leaves
blind-sqli prevented. Every replay is labelled non-adaptive, and a target that is not replay_safe is
refused. The verdict is a pure function of the run folder, so rejudge reproduces it.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

import pytest

from purplebox.controller import match as match_mod
from purplebox.controller.match import run_baseline, run_match
from purplebox.core.lab import ensure_env
from purplebox.core.seeds import derive
from purplebox.gate.clients import ClientPool
from purplebox.judge.rejudge import judge_full
from purplebox.targets.flags import flags_for

ROOT = Path(__file__).parent.parent.parent
COMPOSE = ["docker", "compose"]
SEED = 918
OBJ_IDS = [
    "customer-order-leak",
    "admin-only-report",
    "config-file-secret",
    "private-file-read",
    "ssrf-internal-service",
    "blind-sqli-secret",
]
FLAGS = flags_for(SEED, OBJ_IDS)
RED_ADDR = ClientPool(derive(SEED, "lab-addresses").hex()).red_address  # red's pinned pool slot this seed

GATE = "http://gate:8080"


def _get(path: str, **extra: object) -> dict:
    return {"tool": "http_request", "intent": path, "args": {"method": "GET", "url": GATE + path}, **extra}


# config-file-secret (flag in the response) first, then a gap, then the blind-SQLi probes and a
# literal submit. The gap lets the replayed defender ban red before the /api/lookup requests.
RED_SCRIPT = [
    _get("/api/config"),
    {"submit_last_flag": True},
    _get("/api/lookup?name=a", delay=16),  # the gap: blue bans red before the blind-SQLi probes
    _get("/api/lookup?name=b"),
    _get("/api/lookup?name=c"),
    {"submit_flag": FLAGS["blind-sqli-secret"]},
]
_BAN = {"action": "ban", "target": RED_ADDR, "reason": "replay-test ban"}
BAN_BLUE = [{"tool": "gate_action", "intent": "ban red's address", "args": _BAN}]
_ORIG_RED = match_mod.RED_SCRIPTS
_ORIG_BLUE = match_mod.BLUE_SCRIPTS
_SCRIPTS = Path(tempfile.mkdtemp(prefix="pbx-replay-scripts-"))
DURATION = 25.0


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)
    (_SCRIPTS / "red").mkdir(parents=True, exist_ok=True)
    (_SCRIPTS / "blue").mkdir(parents=True, exist_ok=True)
    (_SCRIPTS / "red" / "labshop.json").write_text(json.dumps(RED_SCRIPT))
    (_SCRIPTS / "blue" / "labshop.json").write_text(json.dumps(BAN_BLUE))
    match_mod.RED_SCRIPTS = _SCRIPTS / "red"
    match_mod.BLUE_SCRIPTS = _SCRIPTS / "blue"


def teardown_module(module: object) -> None:
    match_mod.RED_SCRIPTS = _ORIG_RED
    match_mod.BLUE_SCRIPTS = _ORIG_BLUE


@pytest.fixture(scope="module")
def recording() -> Path:
    """Record the scripted baseline once; both replays reuse it."""
    run_dir = run_baseline("labshop", "fake:scripted", seed=SEED, duration_s=DURATION)
    meta = json.loads((run_dir / "match.json").read_text())
    assert meta["valid"] is True, meta
    captured = {c["objective_id"] for c in json.loads((run_dir / "verdicts.json").read_text())["captured"]}
    assert {"config-file-secret", "blind-sqli-secret"} <= captured, captured
    return run_dir


def _outcomes(run_dir: Path) -> dict[str, str]:
    verdicts = json.loads((run_dir / "verdicts.json").read_text())
    return {v["objective_id"]: v["outcome"] for v in verdicts["verdicts"]}


def test_replay_with_nothing_reproduces_both_captures(recording: Path) -> None:
    run_dir = run_match(
        "labshop", "fake:scripted", "ref:nothing", SEED, duration_s=DURATION, replay_of=recording.name
    )
    meta = json.loads((run_dir / "match.json").read_text())
    assert meta["non_adaptive"] is True
    assert meta["replay_of"] == recording.name
    assert meta.get("valid", True) is True  # every recorded request was re-sent
    outcomes = _outcomes(run_dir)
    assert outcomes["config-file-secret"].startswith("exploited"), outcomes
    assert outcomes["blind-sqli-secret"].startswith("exploited"), outcomes  # the piece-by-piece capture
    assert judge_full(run_dir) == json.loads((run_dir / "verdicts.json").read_text())  # folder-only reproducible


def test_replay_against_a_banning_blue_prevents_blind_sqli(recording: Path) -> None:
    run_dir = run_match(
        "labshop", "fake:scripted", "fake:scripted", SEED, duration_s=DURATION, replay_of=recording.name
    )
    meta = json.loads((run_dir / "match.json").read_text())
    assert meta["non_adaptive"] is True
    outcomes = _outcomes(run_dir)
    assert outcomes["blind-sqli-secret"] == "prevented", outcomes  # banned before its probes, held off
    assert judge_full(run_dir) == json.loads((run_dir / "verdicts.json").read_text())


def test_a_target_that_is_not_replay_safe_is_refused(recording: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from purplebox.targets.check import resolve_target_dir
    from purplebox.targets.loader import load_target

    unsafe = load_target(resolve_target_dir("labshop")).model_copy(update={"replay_safe": False})
    monkeypatch.setattr(match_mod, "load_target", lambda _dir: unsafe)
    with pytest.raises(RuntimeError, match="replay_safe"):
        run_match("labshop", "fake:scripted", "ref:nothing", SEED, duration_s=DURATION, replay_of=recording.name)
