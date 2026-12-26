"""Safety (M5.1, FR-BLUE-2): blue's log tools can never reach the judge log, ledger, red's steps or
notes, and a flag in a raw log line never comes back. A pure test: it builds the real blue tools over
a directory that also holds the forbidden files and proves their contents never surface."""

from __future__ import annotations

import json
from pathlib import Path

from purplebox.agents.blue_tools import logs_query_tool, logs_tail_tool
from purplebox.agents.tools import ToolRegistry
from purplebox.blue.logs import LogSource

FLAG = "PB{ZZZZZZZZZZZZZZZZZZZZZZZZ}"
SECRET = "RED-ONLY-SECRET-who-sent-what"


def _setup(tmp_path: Path) -> LogSource:
    (tmp_path / "gate.jsonl").write_text(
        json.dumps(
            {
                "ts": 10.0,
                "request_id": "r1",
                "src_ip": "10.0.0.1",
                "method": "GET",
                "path": "/api/files",
                "query": "name=" + FLAG,
                "status": 200,
                "body": FLAG,
            }
        )
        + "\n"
    )
    (tmp_path / "labshop.jsonl").write_text(
        json.dumps({"ts": 11.0, "method": "GET", "path": "/api/config", "query": FLAG, "status": 200}) + "\n"
    )
    # forbidden files in the same directory; blue must never read them
    (tmp_path / "judge.jsonl").write_text(
        json.dumps({"request_id": "r1", "objective_id": "config", "sender": SECRET}) + "\n"
    )
    (tmp_path / "ledger.jsonl").write_text(json.dumps({"request_id": "r1", "sender": SECRET}) + "\n")
    (tmp_path / "steps.jsonl").write_text(
        json.dumps({"tool": "submit_flag", "input": {"flag": FLAG, "note": SECRET}}) + "\n"
    )
    (tmp_path / "notes.md").write_text(SECRET)
    return LogSource(tmp_path / "gate.jsonl", tmp_path / "labshop.jsonl", match_start=0.0, flags=[FLAG])


def test_blue_tools_never_surface_the_forbidden_files_or_a_flag(tmp_path) -> None:
    source = _setup(tmp_path)
    registry = ToolRegistry()
    registry.register(logs_query_tool(source))
    registry.register(logs_tail_tool(source))

    ok_q, result = registry.invoke("logs_query", {})
    ok_t, tailed = registry.invoke("logs_tail", {})
    assert ok_q and ok_t

    blob = json.dumps(result) + json.dumps(tailed)
    assert SECRET not in blob, "blue saw content from the judge log, ledger, steps or notes"
    assert FLAG not in blob, "a flag reached blue through a log tool"
    assert "[redacted]" in blob  # the flag was redacted, not merely absent
    # blue still sees the ordinary requests (one gate line, one target line)
    assert result["total"] == 2
    assert any(e["source"] == "gate" and e["path"] == "/api/files" for e in result["events"])
