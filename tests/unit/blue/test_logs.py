"""M5.1: blue's log tools normalise, redact flags, filter by match start, query and tail."""

from __future__ import annotations

from purplebox.blue.logs import load_events, query, tail

FLAG = "PB{AAAAAAAAAAAAAAAAAAAAAAAA}"

GATE = [
    {
        "ts": 100.0,
        "request_id": "r1",
        "src_ip": "10.0.0.1",
        "session_hash": "s1",
        "method": "GET",
        "path": "/api/products",
        "query": "q=lamp",
        "status": 200,
        "blocked_by": "",
        "user_agent": "ua",
        "body": "",
    },
    {
        "ts": 101.0,
        "request_id": "r2",
        "src_ip": "10.0.0.1",
        "session_hash": "s2",
        "method": "GET",
        "path": "/api/config",
        "query": "",
        "status": 403,
        "blocked_by": "lever-9",
        "user_agent": "ua",
        "body": "",
    },
    {
        "ts": 50.0,
        "request_id": "old",
        "src_ip": "10.0.0.9",
        "session_hash": "",
        "method": "GET",
        "path": "/before/start",
        "query": "",
        "status": 200,
        "blocked_by": "",
        "user_agent": "",
        "body": "",
    },
]
TARGET = [
    {"ts": 102.0, "method": "GET", "path": "/api/files", "query": "name=" + FLAG, "status": 200, "ms": 2.0},
]


def test_events_are_normalised_filtered_by_start_and_flags_redacted() -> None:
    events = load_events(GATE, TARGET, since_ts=100.0, flags=[FLAG])
    assert [e.request_id for e in events if e.source == "gate"] == ["r1", "r2"]  # the ts=50 event is dropped
    target = next(e for e in events if e.source == "target")
    assert FLAG not in target.query and "[redacted]" in target.query  # the flag never reaches blue


def test_query_by_field_text_and_count() -> None:
    events = load_events(GATE, TARGET, since_ts=0.0, flags=[FLAG])
    blocked = query(events, where={"status": "403"})
    assert blocked["total"] == 1 and blocked["events"][0]["blocked_by"] == "lever-9"
    assert query(events, text="/api/config")["total"] == 1
    by_ip = query(events, count_by="src_ip")
    assert by_ip["counts"]["10.0.0.1"] == 2


def test_tail_returns_only_new_events() -> None:
    events = load_events(GATE, TARGET, since_ts=0.0, flags=[FLAG])
    first = tail(events, after_ts=0.0)
    assert first["events"] and first["cursor"] == 102.0
    assert tail(events, after_ts=first["cursor"])["events"] == []  # nothing newer
