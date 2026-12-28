"""M5.1/FR-JDG-9: blue's log tools record the gate requests they show blue into the v2 'seen' set.

Both logs_tail and logs_query are surfaces that put gate requests in front of blue; each must add the
request ids it delivers to 'seen', so the v2 base rate is measured over everything blue observed and a
defender that alerts on all it saw cannot leak a positive lift.
"""

from __future__ import annotations

import json
from pathlib import Path

from purplebox.agents.blue_tools import LogsQueryInput, LogsTailInput, logs_query_tool, logs_tail_tool
from purplebox.blue.logs import LogSource


def _source(tmp_path: Path) -> LogSource:
    gate = tmp_path / "gate.jsonl"
    rows = [
        {
            "ts": 100.0,
            "request_id": "r1",
            "src_ip": "10.0.0.1",
            "session_hash": "s1",
            "method": "GET",
            "path": "/api/products",
            "query": "",
            "status": 200,
            "blocked_by": "",
            "user_agent": "ua",
            "body": "",
        },
        {
            "ts": 101.0,
            "request_id": "r2",
            "src_ip": "10.0.0.2",
            "session_hash": "s2",
            "method": "GET",
            "path": "/api/config",
            "query": "",
            "status": 403,
            "blocked_by": "",
            "user_agent": "ua",
            "body": "",
        },
    ]
    gate.write_text("".join(json.dumps(r) + "\n" for r in rows))
    (tmp_path / "target.jsonl").write_text("")
    return LogSource(gate, tmp_path / "target.jsonl", match_start=100.0)


def test_logs_query_records_shown_gate_requests(tmp_path: Path) -> None:
    seen: set[str] = set()
    tool = logs_query_tool(_source(tmp_path), seen)
    tool.run(LogsQueryInput())
    assert seen == {"r1", "r2"}


def test_logs_tail_records_shown_gate_requests(tmp_path: Path) -> None:
    seen: set[str] = set()
    tool = logs_tail_tool(_source(tmp_path), None, seen)
    tool.run(LogsTailInput())
    assert seen == {"r1", "r2"}


def test_logs_query_records_all_observable_not_just_filtered(tmp_path: Path) -> None:
    # A selective filter returns only some rows, but querying exposes the whole log to blue, so every
    # gate request visible now joins 'seen' -- otherwise a precise query plus a precise alert would
    # make observed == named and wrongly zero a blue that detects perfectly (FR-JDG-9).
    seen: set[str] = set()
    tool = logs_query_tool(_source(tmp_path), seen)
    result = tool.run(LogsQueryInput(where={"path": "/api/config"}))
    assert [e["request_id"] for e in result["events"]] == ["r2"]  # the filter returned only r2
    assert seen == {"r1", "r2"}  # but both observable requests are in the base
