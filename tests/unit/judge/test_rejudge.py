"""M6.4: rejudge recomputes a full match's verdicts from its run folder alone (FR-JDG-7)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from purplebox.judge.rejudge import rejudge

FIXTURE = Path(__file__).parent.parent.parent / "fixtures" / "runs" / "full-match"


def test_rejudge_reproduces_the_stored_verdicts() -> None:
    stored = json.loads((FIXTURE / "verdicts.json").read_text())
    assert rejudge(FIXTURE) == stored  # reading only the folder reproduces the stored verdicts
    # the scenario covers a detected capture and a prevention
    outcomes = {v["objective_id"]: v["outcome"] for v in stored["verdicts"]}
    assert outcomes == {"orders": "exploited_detected", "admin": "prevented"}
    assert stored["blue_score"] == 0.8 and stored["red_score"] == 0.4
    # the FR-JDG-5 metrics the judge fills are recorded, not left at their defaults
    assert stored["prevented"] == 1
    assert stored["base_rate"] > 0 and stored["availability"] == 1.0


def test_changing_one_ledger_row_changes_the_verdict(tmp_path) -> None:
    run = tmp_path / "full-match"
    shutil.copytree(FIXTURE, run)
    ledger = run / "ledger.jsonl"
    rows = [json.loads(line) for line in ledger.read_text().splitlines() if line.strip()]
    for row in rows:
        if row.get("kind") == "session":
            row["completed"] = False  # the one benign session no longer finished: availability collapses
    ledger.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    result = rejudge(run)
    assert result["blue_score"] == 0.0  # workflow availability 0 drives every credit to 0
    assert result != json.loads((FIXTURE / "verdicts.json").read_text())


def test_timed_out_request_is_placed_by_its_real_time_and_path(tmp_path: Path) -> None:
    # A request the ledger attributes but the gate never logged (its response timed out) carries a
    # sender time and path, so rejudge places it there, not past every window with an empty path.
    from purplebox.judge.rejudge import _requests

    (tmp_path / "gate.jsonl").write_text("")  # no gate row for this request
    (tmp_path / "judge.jsonl").write_text("")
    (tmp_path / "ledger.jsonl").write_text(
        json.dumps(
            {
                "kind": "request",
                "request_id": "r1",
                "sender": "red",
                "answered_by_lever": False,
                "ts": 1000.5,
                "path": "/orders/7",
            }
        )
        + "\n"
    )
    requests = _requests(tmp_path)
    assert len(requests) == 1
    assert requests[0].t == 1000.5 and requests[0].path == "/orders/7"
