"""Community submissions (M14.1, FR-ARN-6): a submission is a set of run folders. Before a result is
accepted it is re-verified -- every run is rejudged from its own logs and records, which re-checks each
flag and recomputes the scores -- and a run whose stored verdicts do not reproduce exactly is rejected.
A tampered or stale verdicts.json is caught by `purplebox submissions verify`, the gate a submission
must pass before its runs are added to a leaderboard; the judge is the arbiter, not the submitter's
numbers. (`leaderboard build` itself does not re-verify; run verify first.) This catches an edited
verdicts.json, not fabricated evidence: logs and
records that were edited consistently and then rejudged will reproduce, so re-verification proves the
scores follow from the submitted records, not that the records describe a real match.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from purplebox.judge.rejudge import rejudge


@dataclass
class SubmissionResult:
    """Whether one submitted run folder is accepted, and why not if it is rejected."""

    run_id: str
    accepted: bool
    reason: str = ""


def verify_run(run_dir: str | Path) -> SubmissionResult:
    """Accept a submitted run folder only when rejudging it reproduces its stored verdicts exactly."""
    run_dir = Path(run_dir)
    run_id = run_dir.name
    if not (run_dir / "match.json").exists():
        return SubmissionResult(run_id, False, "no match.json")
    stored_path = run_dir / "verdicts.json"
    if not stored_path.exists():
        return SubmissionResult(run_id, False, "no verdicts.json")
    try:
        stored = json.loads(stored_path.read_text())
    except (OSError, ValueError) as error:
        return SubmissionResult(run_id, False, f"unreadable verdicts.json: {error}")
    try:
        recomputed = rejudge(run_dir)
    # A submission is untrusted, so any malformed folder is rejected rather than crashing the batch.
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError, IndexError) as error:
        return SubmissionResult(run_id, False, f"rejudge failed: {error}")
    if recomputed == stored:
        return SubmissionResult(run_id, True)
    return SubmissionResult(run_id, False, "stored verdicts do not reproduce (tampered or stale)")


def verify_submission(run_dirs: list[str | Path]) -> list[SubmissionResult]:
    """Verify every run folder in a submission; a submission is acceptable only if all are accepted."""
    return [verify_run(d) for d in run_dirs]
