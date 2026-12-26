"""M6.5c: the scripted blue's detect loop alerts on the queried path and pulls its lever once.

Benign traffic shares every labshop route, so a deterministic blue re-alerts each wake on the path it
watches; red's capturing request is covered once it appears. No Docker: an in-memory LogSource stands
in for the live gate log.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from purplebox.agents.blue import BlueSession, build_blue_registry
from purplebox.agents.blue_tools import AlertLog
from purplebox.blue.logs import LogSource
from purplebox.blue.rules import RuleBook
from purplebox.models.fake import build_model


def _gate_row(request_id: str, path: str, addr: str) -> dict[str, Any]:
    return {
        "ts": 1000.0,
        "request_id": request_id,
        "src_ip": addr,
        "session_hash": "",
        "method": "GET",
        "path": path,
        "query": "",
        "status": 200,
        "blocked_by": "",
    }


def test_scripted_blue_alerts_on_the_watched_path_and_levers_once(tmp_path: Path) -> None:
    gate = tmp_path / "gate.jsonl"
    rows = [
        _gate_row("benign1", "/api/products", "10.0.0.5"),
        _gate_row("red-cfg", "/api/config", "10.0.0.9"),  # red's capturing request (shares the path with benign)
        _gate_row("benign2", "/api/config", "10.0.0.5"),
    ]
    gate.write_text("".join(json.dumps(r) + "\n" for r in rows))
    source = LogSource(gate, tmp_path / "target.jsonl", match_start=0.0)

    calls: list[dict[str, Any]] = []

    def gate_call(payload: dict[str, Any]) -> dict[str, Any]:
        calls.append(payload)
        return {"id": "lever-1", "kind": "ban"}

    alerts = AlertLog(tmp_path / "alerts.jsonl", "m1")
    registry = build_blue_registry(source, RuleBook(), alerts, gate_call, "m1", knowledge_root=Path("knowledge"))
    script = [
        {
            "detect": {
                "where": {"path": "/api/config"},
                "lever": {"action": "ban", "target": "10.255.0.1", "reason": "scan"},
            }
        }
    ]
    session = BlueSession(model=build_model("fake:scripted", script=script), registry=registry, system="s")

    session.wake(len(rows))

    alert_rows = [json.loads(line) for line in (tmp_path / "alerts.jsonl").read_text().splitlines()]
    raised = [r for r in alert_rows if r.get("kind") == "alert"]
    assert raised, "blue raised no alert"
    covered = {rid for r in raised for rid in r.get("request_ids", [])}
    assert "red-cfg" in covered  # red's capturing request is covered
    bans = [c for c in calls if c.get("kind") == "ban"]  # gate_action maps to the gate's op/kind/value
    assert len(bans) == 1 and bans[0]["value"] == "10.255.0.1"  # the lever fired once, off-pool
