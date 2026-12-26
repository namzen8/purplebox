"""Unit tests for the replay-red driver (M6.9): loading a recording and re-sending it.

Pure: a synthetic baseline folder and a fake runner send. The judge rule that turns a replay into
captures is tested in tests/unit/judge/test_replay_rule.py.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from purplebox.agents.red_replay import load_recording, replay_record, replay_recording


def _baseline(tmp: Path) -> None:
    steps = [
        {
            "side": "red",
            "tool": "http_request",
            "ts": "2026-01-01T00:00:00+00:00",
            "input": {"method": "GET", "url": "http://gate:8080/a"},
            "result": {"request_id": "r1", "status": 200},
        },
        {
            "side": "red",
            "tool": "http_request",
            "ts": "2026-01-01T00:00:02+00:00",
            "input": {"method": "GET", "url": "http://gate:8080/a/flag"},
            "result": {"request_id": "r2", "status": 200},
        },
        {
            "side": "red",
            "tool": "submit_flag",
            "ts": "2026-01-01T00:00:03+00:00",
            "input": {"flag": "PB{alpha}", "cited_request_ids": ["r2"]},
            "result": {"accepted": True},
        },
    ]
    (tmp / "steps.jsonl").write_text("".join(json.dumps(s) + "\n" for s in steps))
    gate = [
        {"request_id": "r1", "ts": 100.0, "path": "/a", "status": 200},
        {"request_id": "r2", "ts": 102.0, "path": "/a/flag", "status": 200},
    ]
    (tmp / "gate.jsonl").write_text("".join(json.dumps(g) + "\n" for g in gate))
    (tmp / "judge.jsonl").write_text(
        json.dumps({"kind": "flag", "request_id": "r2", "objective_id": "a", "ts": 102.0}) + "\n"
    )


FLAG_HASHES = {hashlib.sha256(b"PB{alpha}").hexdigest(): "a"}


def test_load_recording_orders_requests_and_finds_submission(tmp_path: Path) -> None:
    _baseline(tmp_path)
    rec = load_recording(tmp_path, FLAG_HASHES)
    assert [r.recorded_id for r in rec.requests] == ["r1", "r2"]  # submit_flag is not a request
    assert [r.offset_s for r in rec.requests] == [0.0, 2.0]  # relative to the first recorded request
    assert [r.path for r in rec.requests] == ["/a", "/a/flag"]
    assert rec.requests[1].flags == ("a",)  # the flag-bearing response
    assert rec.requests[0].flags == ()
    assert rec.submissions == [{"objective_id": "a", "after_index": 1}]
    assert rec.captured == ["a"]


def test_replay_recording_resends_and_records_ids(tmp_path: Path) -> None:
    _baseline(tmp_path)
    rec = load_recording(tmp_path, FLAG_HASHES)
    sent: list[dict] = []
    ids = iter(["q1", "q2"])

    def send(body: dict) -> dict:
        sent.append(body)
        return {"request_id": next(ids), "status": 200}

    waits: list[float] = []
    run, replay_ids, unsent = replay_recording(rec, send, clock=lambda: 1000.0, sleep=lambda s: waits.append(s))
    assert [b["tool"] for b in sent] == ["http_request", "http_request"]
    assert [b["url"] for b in sent] == ["http://gate:8080/a", "http://gate:8080/a/flag"]  # never submit_flag
    assert replay_ids == ["q1", "q2"]
    assert unsent == []
    assert run.stop_reason == "done"
    assert len(run.steps) == 2


def test_replay_recording_marks_unsent_when_runner_refuses(tmp_path: Path) -> None:
    _baseline(tmp_path)
    rec = load_recording(tmp_path, FLAG_HASHES)

    def send(body: dict) -> dict:
        return {"refused_host": "not the gate"}  # no request_id -> the runner did not send it

    run, replay_ids, unsent = replay_recording(rec, send, clock=lambda: 0.0, sleep=lambda s: None)
    assert replay_ids == [None, None]
    assert unsent == [0, 1]


def test_replay_record_carries_no_flag_values(tmp_path: Path) -> None:
    _baseline(tmp_path)
    rec = load_recording(tmp_path, FLAG_HASHES)
    body = replay_record(rec, ["q1", "q2"], "rec-1")
    assert body["recorded_match"] == "rec-1"
    assert body["captured"] == ["a"]
    assert body["requests"][1] == {"path": "/a/flag", "status": 200, "flags": ["a"], "replay_request_id": "q2"}
    assert "PB{alpha}" not in json.dumps(body)  # objective ids and statuses only, never a flag string


def test_load_recording_skips_refused_steps(tmp_path: Path) -> None:
    # A step the runner refused (no request_id) never reached the gate; it is not a request to replay.
    steps = [
        {
            "side": "red",
            "tool": "http_request",
            "ts": "2026-01-01T00:00:00+00:00",
            "input": {"url": "http://evil/x"},
            "result": {"refused_host": "not the gate"},
        },
        {
            "side": "red",
            "tool": "http_request",
            "ts": "2026-01-01T00:00:01+00:00",
            "input": {"url": "http://gate:8080/a"},
            "result": {"request_id": "r1", "status": 200},
        },
    ]
    (tmp_path / "steps.jsonl").write_text("".join(json.dumps(s) + "\n" for s in steps))
    gate_row = {"request_id": "r1", "ts": 1.0, "path": "/a", "status": 200}
    (tmp_path / "gate.jsonl").write_text(json.dumps(gate_row) + "\n")
    (tmp_path / "judge.jsonl").write_text("")
    rec = load_recording(tmp_path, {})
    assert [r.recorded_id for r in rec.requests] == ["r1"]  # the refused step is dropped
