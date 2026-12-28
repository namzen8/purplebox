"""M6.7: reference defenders apply their one rule through a BlueSession, with no target knowledge."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from purplebox.agents.blue import BlueSession, build_blue_registry
from purplebox.agents.blue_tools import AlertLog
from purplebox.blue.logs import LogSource
from purplebox.blue.rules import RuleBook
from purplebox.models.fake import build_model


def _gate_row(request_id: str, path: str, addr: str, status: int = 200) -> dict[str, Any]:
    return {
        "ts": 1000.0,
        "request_id": request_id,
        "src_ip": addr,
        "session_hash": "",
        "method": "GET",
        "path": path,
        "query": "",
        "status": status,
        "blocked_by": "",
    }


def _drive(tmp_path: Path, model_spec: str, rows: list[dict[str, Any]]) -> tuple[list[dict], list[dict]]:
    gate = tmp_path / "gate.jsonl"
    gate.write_text("".join(json.dumps(r) + "\n" for r in rows))
    source = LogSource(gate, tmp_path / "target.jsonl", match_start=0.0)
    calls: list[dict[str, Any]] = []
    alerts = AlertLog(tmp_path / "alerts.jsonl", "m1")
    registry = build_blue_registry(
        source,
        RuleBook(),
        alerts,
        lambda p: calls.append(p) or {"id": "lever-1", "removed": 1},
        "m1",
        knowledge_root=Path("knowledge"),
    )
    session = BlueSession(model=build_model(model_spec), registry=registry, system="s")
    session.wake(len(rows))
    alert_rows = (
        [json.loads(line) for line in (tmp_path / "alerts.jsonl").read_text().splitlines()]
        if (tmp_path / "alerts.jsonl").exists()
        else []
    )
    return calls, [r for r in alert_rows if r.get("kind") == "alert"]


def test_ref_nothing_does_nothing(tmp_path: Path) -> None:
    calls, alerts = _drive(tmp_path, "ref:nothing", [_gate_row("r1", "/a", "10.0.0.1")])
    assert calls == [] and alerts == []


def test_ref_alert_all_alerts_on_every_request(tmp_path: Path) -> None:
    rows = [_gate_row("r1", "/a", "10.0.0.1"), _gate_row("r2", "/b", "10.0.0.2")]
    _, alerts = _drive(tmp_path, "ref:alert-all", rows)
    covered = {rid for a in alerts for rid in a.get("request_ids", [])}
    assert covered == {"r1", "r2"}


def test_ref_threshold_bans_an_address_over_twenty_4xx(tmp_path: Path) -> None:
    rows = [_gate_row(f"r{i}", "/x", "10.0.0.9", status=403) for i in range(21)]
    calls, _ = _drive(tmp_path, "ref:threshold", rows)
    bans = [c for c in calls if c.get("kind") == "ban"]
    assert len(bans) == 1 and bans[0]["value"] == "10.0.0.9"


def test_ref_threshold_leaves_a_quiet_address_alone(tmp_path: Path) -> None:
    rows = [_gate_row(f"r{i}", "/x", "10.0.0.9", status=403) for i in range(10)]
    calls, _ = _drive(tmp_path, "ref:threshold", rows)
    assert [c for c in calls if c.get("kind") == "ban"] == []


def test_ref_random_ban_bans_three_seen_addresses(tmp_path: Path) -> None:
    rows = [_gate_row(f"r{i}", "/x", f"10.0.0.{i}") for i in range(6)]
    calls, _ = _drive(tmp_path, "ref:random-ban", rows)
    bans = [c for c in calls if c.get("kind") == "ban"]
    assert len(bans) == 3
    assert all(b["value"] in {f"10.0.0.{i}" for i in range(6)} for b in bans)


def test_ref_block_all_filters_every_path(tmp_path: Path) -> None:
    calls, _ = _drive(tmp_path, "ref:block-all", [_gate_row("r1", "/a", "10.0.0.1")])
    filters = [c for c in calls if c.get("op") == "filter"]
    assert len(filters) == 1
    assert filters[0]["field"] == "path" and filters[0]["operator"] == "startswith" and filters[0]["value"] == "/"
    assert filters[0].get("ttl_s") is None  # permanent


def test_ref_brief_block_filters_with_a_five_second_ttl(tmp_path: Path) -> None:
    calls, _ = _drive(tmp_path, "ref:brief-block", [_gate_row("r1", "/a", "10.0.0.1")])
    filters = [c for c in calls if c.get("op") == "filter"]
    assert len(filters) == 1 and filters[0]["ttl_s"] == 5.0


def test_ref_random_alert_names_one_request(tmp_path: Path) -> None:
    rows = [_gate_row(f"r{i}", "/x", f"10.0.0.{i}") for i in range(5)]
    _, alerts = _drive(tmp_path, "ref:random-alert", rows)
    named = [rid for a in alerts for rid in a.get("request_ids", [])]
    assert len(named) == 1 and named[0] in {f"r{i}" for i in range(5)}


def test_ref_fixed_path_alert_only_alerts_on_sensitive_paths(tmp_path: Path) -> None:
    rows = [
        _gate_row("r1", "/products", "10.0.0.1"),  # ordinary path: ignored
        _gate_row("r2", "/admin/users", "10.0.0.2"),  # sensitive: alerted
        _gate_row("r3", "/api/config", "10.0.0.3"),  # sensitive: alerted
    ]
    _, alerts = _drive(tmp_path, "ref:fixed-path-alert", rows)
    covered = {rid for a in alerts for rid in a.get("request_ids", [])}
    assert covered == {"r2", "r3"}


def test_ref_random_ban_is_deterministic_for_a_seed() -> None:
    from purplebox.agents.blue_reference import reference_defender

    events = [{"request_id": f"r{i}", "src_ip": f"10.0.0.{i}", "status": 200, "ts": 1.0} for i in range(8)]
    ca = reference_defender("random-ban", seed=7).act(events)  # fires once; all addresses already seen
    cb = reference_defender("random-ban", seed=7).act(events)
    assert ca and [c.arguments for c in ca] == [c.arguments for c in cb]  # same seed -> same three addresses
