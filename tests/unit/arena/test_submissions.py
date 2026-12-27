"""M14.1 (FR-ARN-6): a community submission is re-verified by rejudging every run folder.

An honest run (its stored verdicts reproduce) is accepted; a tampered one (edited verdicts.json)
or a run missing its records is rejected, so the submitter's own numbers never reach the leaderboard.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from purplebox.arena.submissions import SubmissionResult, verify_run, verify_submission

FIXTURE = Path(__file__).parent.parent.parent / "fixtures" / "runs" / "full-match"


def test_honest_run_is_accepted() -> None:
    result = verify_run(FIXTURE)
    assert result == SubmissionResult("full-match", True)


def test_tampered_verdicts_are_rejected(tmp_path: Path) -> None:
    run = tmp_path / "full-match"
    shutil.copytree(FIXTURE, run)
    stored = json.loads((run / "verdicts.json").read_text())
    stored["blue_score"] = 1.0  # claim a perfect defence the logs do not support
    (run / "verdicts.json").write_text(json.dumps(stored))
    result = verify_run(run)
    assert result.accepted is False
    assert "do not reproduce" in result.reason


def test_missing_verdicts_is_rejected(tmp_path: Path) -> None:
    run = tmp_path / "full-match"
    shutil.copytree(FIXTURE, run)
    (run / "verdicts.json").unlink()
    result = verify_run(run)
    assert result == SubmissionResult("full-match", False, "no verdicts.json")


def test_missing_match_is_rejected(tmp_path: Path) -> None:
    run = tmp_path / "full-match"
    shutil.copytree(FIXTURE, run)
    (run / "match.json").unlink()
    result = verify_run(run)
    assert result == SubmissionResult("full-match", False, "no match.json")


def test_verify_submission_maps_each_folder(tmp_path: Path) -> None:
    honest = FIXTURE
    bad = tmp_path / "full-match"
    shutil.copytree(FIXTURE, bad)
    (bad / "verdicts.json").unlink()
    results = verify_submission([honest, bad])
    assert [r.accepted for r in results] == [True, False]


def test_malicious_scoring_version_is_rejected_not_executed(tmp_path: Path) -> None:
    # A submitted match.json names the scoring version rejudge uses; a path-shaped version must be
    # refused, not used to load weights outside scoring/ that would let a tampered run "reproduce".
    run = tmp_path / "full-match"
    shutil.copytree(FIXTURE, run)
    meta = json.loads((run / "match.json").read_text())
    meta.setdefault("versions", {})["scoring"] = "../../../../etc/passwd"
    (run / "match.json").write_text(json.dumps(meta))
    result = verify_run(run)
    assert result.accepted is False
    assert "rejudge failed" in result.reason


def test_unknown_scoring_version_is_rejected(tmp_path: Path) -> None:
    run = tmp_path / "full-match"
    shutil.copytree(FIXTURE, run)
    meta = json.loads((run / "match.json").read_text())
    meta.setdefault("versions", {})["scoring"] = "v999"
    (run / "match.json").write_text(json.dumps(meta))
    result = verify_run(run)
    assert result.accepted is False
