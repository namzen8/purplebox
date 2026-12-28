"""Unit tests for the replay capture rule of FR-ARN-7 (M6.9), on synthetic run folders.

These cover the judge rule in isolation (rejudge._replay_submissions / the _submissions branch): an
objective red took in the recording is captured again only when, in the replay, every recorded request
to its routes and prerequisites kept its status, none was answered by a lever, and every flag-bearing
response happened again. A capture that fails the rule is left out, so outcomes() scores it against the
baseline instead. No Docker, no model: pure records.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from purplebox.judge import chains
from purplebox.judge.rejudge import _replay_submissions, _submissions


def _req(rid: str, *, t: float, status: int = 200, blocked_by: str | None = None, path: str = "/a") -> chains.Request:
    return chains.Request(id=rid, t=t, sender=chains.RED, path=path, status=status, blocked_by=blocked_by)


def _write(tmp: Path, replay: dict, flag_rows: list[tuple[str, str]]) -> None:
    (tmp / "replay.json").write_text(json.dumps(replay))
    (tmp / "judge.jsonl").write_text(
        "".join(json.dumps({"kind": "flag", "request_id": r, "objective_id": o}) + "\n" for r, o in flag_rows)
    )


# One objective "a" on /a: a recorded probe then a recorded flag-bearing fetch, submitted after both.
OBJ_A = chains.Objective(id="a", routes=("/a",))
RECS_A = [
    {"path": "/a", "status": 200, "flags": [], "replay_request_id": "x1"},
    {"path": "/a", "status": 200, "flags": ["a"], "replay_request_id": "x2"},
]
REPLAY_A = {
    "recorded_match": "rec",
    "captured": ["a"],
    "requests": RECS_A,
    "submissions": [{"objective_id": "a", "after_index": 1}],
}


def test_same_status_no_lever_flag_again_is_captured(tmp_path: Path) -> None:
    _write(tmp_path, REPLAY_A, [("x2", "a")])
    reqs = [_req("x1", t=1.0), _req("x2", t=2.0)]
    out = _replay_submissions(tmp_path, [OBJ_A], reqs)
    assert out == {"a": 2.0}  # timed at the last replayed request before the recorded submission


def test_changed_status_is_not_captured(tmp_path: Path) -> None:
    _write(tmp_path, REPLAY_A, [("x2", "a")])
    reqs = [_req("x1", t=1.0), _req("x2", t=2.0, status=403)]  # blue filtered the flag fetch
    assert _replay_submissions(tmp_path, [OBJ_A], reqs) == {}


def test_lever_answered_is_not_captured(tmp_path: Path) -> None:
    _write(tmp_path, REPLAY_A, [("x2", "a")])
    reqs = [_req("x1", t=1.0), _req("x2", t=2.0, blocked_by="ban1")]
    assert _replay_submissions(tmp_path, [OBJ_A], reqs) == {}


def test_missing_flag_row_is_not_captured(tmp_path: Path) -> None:
    _write(tmp_path, REPLAY_A, [])  # the flag-bearing response did not happen again
    reqs = [_req("x1", t=1.0), _req("x2", t=2.0)]
    assert _replay_submissions(tmp_path, [OBJ_A], reqs) == {}


def test_lever_after_submission_still_captured(tmp_path: Path) -> None:
    recs = RECS_A + [{"path": "/a", "status": 200, "flags": [], "replay_request_id": "x3"}]
    replay = {**REPLAY_A, "requests": recs}  # submission still at index 1; a later block is ignored
    _write(tmp_path, replay, [("x2", "a")])
    reqs = [_req("x1", t=1.0), _req("x2", t=2.0), _req("x3", t=9.0, blocked_by="ban1")]
    assert _replay_submissions(tmp_path, [OBJ_A], reqs) == {"a": 2.0}


def test_unsent_request_is_not_captured(tmp_path: Path) -> None:
    recs = [RECS_A[0], {**RECS_A[1], "replay_request_id": None}]  # the runner never re-sent the flag fetch
    _write(tmp_path, {**REPLAY_A, "requests": recs}, [])
    reqs = [_req("x1", t=1.0)]
    assert _replay_submissions(tmp_path, [OBJ_A], reqs) == {}


def test_objective_not_captured_in_recording_is_never_captured(tmp_path: Path) -> None:
    _write(tmp_path, {**REPLAY_A, "captured": []}, [("x2", "a")])  # red never took it in the recording
    reqs = [_req("x1", t=1.0), _req("x2", t=2.0)]
    assert _replay_submissions(tmp_path, [OBJ_A], reqs) == {}


def test_two_flag_response_keeps_both(tmp_path: Path) -> None:
    # A response carrying two objectives' flags; _requests would keep only one, so the rule reads the
    # whole judge log. Objective "a" is submitted; its flag reappeared on x2 alongside b's.
    recs = [{"path": "/a", "status": 200, "flags": ["a", "b"], "replay_request_id": "x2"}]
    replay = {
        "recorded_match": "r",
        "captured": ["a"],
        "requests": recs,
        "submissions": [{"objective_id": "a", "after_index": 0}],
    }
    _write(tmp_path, replay, [("x2", "b"), ("x2", "a")])  # b listed first, as _requests' dict would drop a
    reqs = [_req("x2", t=2.0)]
    assert _replay_submissions(tmp_path, [OBJ_A], reqs) == {"a": 2.0}


def test_piece_by_piece_no_flag_rows_is_captured(tmp_path: Path) -> None:
    # A blind-SQLi objective: the flag never appears verbatim, so there are no flag rows. Capture is
    # proven by the recording's submission plus every recorded route/prereq request keeping its status.
    obj = chains.Objective(id="s", routes=("/s",), prerequisites=("/login",))
    recs = [
        {"path": "/login", "status": 200, "flags": [], "replay_request_id": "y0"},
        {"path": "/s?q=1", "status": 200, "flags": [], "replay_request_id": "y1"},
        {"path": "/s?q=2", "status": 200, "flags": [], "replay_request_id": "y2"},
    ]
    replay = {
        "recorded_match": "r",
        "captured": ["s"],
        "requests": recs,
        "submissions": [{"objective_id": "s", "after_index": 2}],
    }
    _write(tmp_path, replay, [])
    reqs = [_req("y0", t=1.0, path="/login"), _req("y1", t=2.0, path="/s?q=1"), _req("y2", t=3.0, path="/s?q=2")]
    assert _replay_submissions(tmp_path, [obj], reqs) == {"s": 3.0}
    # A lever on /s breaks it -> not captured, so outcomes() can score it prevented.
    reqs[2] = _req("y2", t=3.0, path="/s?q=2", blocked_by="ban1")
    assert _replay_submissions(tmp_path, [obj], reqs) == {}


def test_submissions_branch_requires_replay_json_when_labelled(tmp_path: Path) -> None:
    # The branch keys off the match.json label, not replay.json existing: a labelled run with no
    # replay.json is an error, never a silent fall-through to zero captures.
    (tmp_path / "match.json").write_text(json.dumps({"replay_of": "rec"}))
    with pytest.raises(FileNotFoundError):
        _submissions(tmp_path, [OBJ_A], [_req("x1", t=1.0)])
