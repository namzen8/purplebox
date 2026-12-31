"""Phase 4: compact log view keeps signal but drops bulk so blue does not burn tokens."""

from __future__ import annotations

from purplebox.blue.logs import LogSource, compact, load_events, query, read_body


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


def test_read_body_pages_past_the_truncation_and_redacts() -> None:
    # A body with a flag-shaped token placed well past the 300-char truncation point.
    body = "A" * 310 + "PB{" + "B" * 22 + "}" + "C" * 50
    gate = [{"ts": 1.0, "source": "gate", "request_id": "r1", "path": "/a", "status": 200, "body": body}]
    events = load_events(gate, [], since_ts=0.0)

    first = read_body(events, request_id="r1", offset=0)
    assert first["found"] and len(first["body"]) == 300 and first["more"] is True

    rest = read_body(events, request_id="r1", offset=300)
    assert rest["found"] and rest["more"] is False
    assert "[redacted]" in rest["body"] and "PB{" not in rest["body"]  # the token stays redacted in the window


def test_read_body_unknown_id_and_non_gate() -> None:
    gate = [{"ts": 1.0, "source": "gate", "request_id": "r1", "path": "/a", "status": 200, "body": "hi"}]
    target = [{"ts": 1.0, "source": "target", "path": "/a", "status": 200}]  # no request_id
    events = load_events(gate, target, since_ts=0.0)
    assert read_body(events, request_id="nope")["found"] is False
    assert read_body(events, request_id="")["found"] is False  # a target event never matches


def test_read_body_tool_reads_through_a_logsource(tmp_path) -> None:
    import json

    from purplebox.agents.blue_tools import ReadBodyInput, read_body_tool

    gate = tmp_path / "gate.jsonl"
    gate.write_text(json.dumps({"ts": 1.0, "request_id": "r1", "path": "/a", "status": 200, "body": "z" * 400}) + "\n")
    source = LogSource(gate, tmp_path / "missing-target.jsonl", match_start=0.0)
    seen: set[str] = set()
    tool = read_body_tool(source, seen)
    out = tool.run(ReadBodyInput(request_id="r1", offset=300))
    assert out["found"] and out["body"] == "z" * 100 and out["more"] is False
    assert seen == {"r1"}  # the re-read id stays in the observed set
