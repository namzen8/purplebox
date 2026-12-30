"""Phase 4: compact log view keeps signal but drops bulk so blue does not burn tokens."""

from __future__ import annotations

from purplebox.blue.logs import compact, load_events, query


def test_compact_truncates_body_and_drops_empty_fields() -> None:
    row = {
        "ts": 1.0,
        "source": "gate",
        "request_id": "r1",
        "src_ip": "10.0.0.1",
        "session_hash": "",
        "method": "POST",
        "path": "/api/login",
        "query": "",
        "status": 200,
        "blocked_by": "",
        "user_agent": "",
        "body": "x" * 500,
    }
    out = compact(row)
    assert out["ts"] == 1.0 and out["source"] == "gate"  # always kept
    assert "session_hash" not in out and "query" not in out and "blocked_by" not in out  # empty dropped
    assert "user_agent" not in out
    assert len(out["body"]) == 301 and out["body"].endswith("…")  # truncated to _BODY_MAX + ellipsis
    assert out["path"] == "/api/login" and out["status"] == 200  # signal kept


def test_compact_keeps_a_short_body_whole() -> None:
    assert compact({"ts": 1.0, "source": "gate", "body": "short"})["body"] == "short"


def test_query_events_are_compacted() -> None:
    gate = [{"ts": 2.0, "source": "gate", "request_id": "r", "path": "/a", "status": 200, "body": "y" * 400}]
    events = load_events(gate, [], since_ts=0.0)
    out = query(events, text="")
    assert out["total"] == 1
    ev = out["events"][0]
    assert ev["body"].endswith("…") and "session_hash" not in ev  # compacted in query output


def test_counts_still_work() -> None:
    gate = [
        {"ts": 1.0, "source": "gate", "request_id": "a", "path": "/x", "status": 404},
        {"ts": 2.0, "source": "gate", "request_id": "b", "path": "/x", "status": 404},
    ]
    events = load_events(gate, [], since_ts=0.0)
    assert query(events, count_by="status")["counts"] == {"404": 2}
