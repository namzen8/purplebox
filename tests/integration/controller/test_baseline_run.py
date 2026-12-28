"""M4.9: a red-only baseline run writes eight judged files; the scripted capture is verified.

Needs Docker. A short traffic window keeps the test quick; the run is still a full baseline.
"""

import json
import subprocess
from pathlib import Path

from purplebox.controller.match import judge_baseline, run_baseline
from purplebox.core.lab import ensure_env

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]
EIGHT = {
    "match.json",
    "steps.jsonl",
    "gate.jsonl",
    "judge.jsonl",
    "ledger.jsonl",
    "objectives.json",
    "verdicts.json",
    "audit.jsonl",
}


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)


def test_baseline_run_writes_eight_files_and_a_verified_capture() -> None:
    run_dir = run_baseline("labshop", "fake:scripted", seed=1, duration_s=8.0)
    present = {p.name for p in run_dir.iterdir()}
    assert present >= EIGHT, f"missing run files: {EIGHT - present}"

    assert json.loads((run_dir / "match.json").read_text())["valid"] is True

    verdicts = json.loads((run_dir / "verdicts.json").read_text())
    captured = {c["objective_id"] for c in verdicts["captured"] if c["verified"]}
    assert "config-file-secret" in captured, verdicts
    assert 0.0 <= verdicts["availability"] <= 1.0
    assert "base_rate" in verdicts and "request_availability" in verdicts

    # the verdict is a pure function of the folder: rejudge reproduces it
    assert judge_baseline(run_dir) == verdicts

    # red's submission surfaced only {accepted}; the objective id never went back to the model
    steps = [json.loads(line) for line in (run_dir / "steps.jsonl").read_text().splitlines()]
    submits = [s for s in steps if s["tool"] == "submit_flag"]
    assert submits and submits[0]["result"] == {"accepted": True}
    assert all("objective" not in json.dumps(s["result"]) for s in submits)
