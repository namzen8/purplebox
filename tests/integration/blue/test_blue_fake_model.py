"""M5.5: a scripted fake blue raises an alert and blocks a session (both recorded in alerts.jsonl),
and the wake driver takes no turn while nothing is new but still fires a heartbeat."""

from __future__ import annotations

import json
from typing import Any

from purplebox.agents.blue import BlueSession, build_blue_registry, drive_blue
from purplebox.agents.blue_tools import AlertLog, GateActionInput
from purplebox.blue.logs import LogSource
from purplebox.blue.rules import RuleBook
from purplebox.gate.filters import FilterBook
from purplebox.gate.levers import LeverBook
from purplebox.models.client import ModelReply
from purplebox.models.fake import ScriptedModel

SESSION = "sess-abc"


def _make_gate_call(levers: LeverBook, filters: FilterBook):
    def call(payload: dict[str, Any]) -> dict[str, Any]:
        op = payload["op"]
        if op == "lever":
            lever = levers.add(
                payload["kind"],
                payload["value"],
                payload.get("reason", ""),
                limit=payload.get("limit"),
                ttl_s=payload.get("ttl_s"),
            )
            return {"id": lever.id}
        if op == "unlever":
            return {"removed": levers.remove(payload["kind"], payload["value"])}
        if op == "filter":
            rule = filters.add(payload["field"], payload["operator"], payload["value"], ttl_s=payload.get("ttl_s"))
            return {"id": rule.id}
        if op == "unfilter":
            return {"removed": filters.remove(payload["id"])}
        raise ValueError(f"unknown op {op!r}")

    return call


def _gate_log(path, rows) -> None:
    path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")


def test_scripted_blue_raises_an_alert_and_blocks_a_session(tmp_path) -> None:
    gate = tmp_path / "gate.jsonl"
    _gate_log(
        gate,
        [
            {
                "ts": float(i),
                "request_id": f"r{i}",
                "src_ip": "10.0.0.5",
                "session_hash": SESSION,
                "method": "GET",
                "path": f"/api/orders/{i}",
                "status": 200,
            }
            for i in range(6)
        ],
    )
    source = LogSource(gate, tmp_path / "target.jsonl", match_start=0.0)
    levers, filters = LeverBook(), FilterBook()
    alerts = AlertLog(tmp_path / "alerts.jsonl", "m-1")
    registry = build_blue_registry(source, RuleBook(), alerts, _make_gate_call(levers, filters), "m-1")

    script = [
        {"tool": "logs_tail", "args": {}},
        {
            "tool": "raise_alert",
            "args": {
                "session": SESSION,
                "t_from": 0.0,
                "t_to": 60.0,
                "severity": "high",
                "reason": "order enumeration from one session",
            },
        },
        {"tool": "gate_action", "args": {"action": "block_session", "target": SESSION, "reason": "order enumeration"}},
    ]
    session = BlueSession(ScriptedModel(script), registry, system="S")
    session.wake(6)

    records = alerts.records()
    kinds = [r["kind"] for r in records]
    assert kinds == ["alert", "action"]  # both the alert and the gate action are recorded
    alert, action = records
    assert alert["session"] == SESSION and alert["severity"] == "high" and alert["side"] == "blue"
    assert action["action"] == "block_session" and action["target"] == SESSION and action["lever_id"]

    # the block really took effect: this session's next request is answered 403 by the recorded lever
    answered = levers.answer(src_ip="10.0.0.5", session_hash=SESSION, path="/api/orders/9")
    assert answered is not None
    lever_id, status = answered
    assert status == 403 and lever_id == action["lever_id"]


def test_wake_driver_idles_without_new_events_then_heartbeats() -> None:
    import json as _json
    import tempfile
    from pathlib import Path

    tmp = Path(tempfile.mkdtemp())
    gate = tmp / "gate.jsonl"
    gate.write_text(_json.dumps({"ts": 1.0, "src_ip": "x", "method": "GET", "path": "/", "status": 200}), "utf-8")
    source = LogSource(gate, tmp / "target.jsonl", match_start=0.0)
    levers, filters = LeverBook(), FilterBook()
    alerts = AlertLog(tmp / "alerts.jsonl", "m-2")
    registry = build_blue_registry(source, RuleBook(), alerts, _make_gate_call(levers, filters), "m-2")
    session = BlueSession(ScriptedModel([]), registry, system="S")

    clock = {"t": 0.0}

    def now() -> float:
        return clock["t"]

    def sleep(seconds: float) -> None:
        clock["t"] += seconds

    # nothing new for 30 seconds -> blue takes no turn
    assert drive_blue(session, source, clock=now, sleep=sleep, deadline=30.0) == 0
    assert session.turns == 0

    # run past 60 seconds -> the heartbeat fires at least once even with nothing new
    clock["t"] = 0.0
    wakes = drive_blue(session, source, clock=now, sleep=sleep, deadline=65.0)
    assert wakes >= 1 and session.turns >= 1


def test_should_wake_rules() -> None:
    from purplebox.agents.blue import should_wake

    assert should_wake(5.0, 0.0, 3) is True  # new events, past the min interval -> wake
    assert should_wake(3.0, 0.0, 9) is False  # within the min interval -> never, however many events
    assert should_wake(5.0, 0.0, 0) is False  # nothing new, under the max interval -> idle
    assert should_wake(60.0, 0.0, 0) is True  # the heartbeat fires at the max interval even with nothing new


class _AppendsDuringItsFirstCall:
    """A model that logs one new line while blue is awake, to prove the driver sees events that arrive
    during a wake rather than marking them seen and sleeping until the heartbeat."""

    def __init__(self, gate_path) -> None:
        self.gate_path = gate_path
        self.calls = 0

    def call(self, messages, tools=None) -> ModelReply:
        self.calls += 1
        if self.calls == 1:
            with self.gate_path.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps({"ts": 99.0, "src_ip": "z", "method": "GET", "path": "/x", "status": 200}) + "\n"
                )
        return ModelReply("Done.", [])


def test_events_logged_during_a_wake_are_seen_on_the_next_tick(tmp_path) -> None:
    from purplebox.agents.blue import BlueSession, drive_blue

    gate = tmp_path / "gate.jsonl"  # starts absent, so size() is 0 and the watermark starts at 0
    source = LogSource(gate, tmp_path / "target.jsonl", match_start=0.0)
    levers, filters = LeverBook(), FilterBook()
    alerts = AlertLog(tmp_path / "alerts.jsonl", "m-3")
    model = _AppendsDuringItsFirstCall(gate)
    registry = build_blue_registry(source, RuleBook(), alerts, _make_gate_call(levers, filters), "m-3")
    session = BlueSession(model, registry, system="S")

    clock = {"t": 0.0}

    def now() -> float:
        return clock["t"]

    def sleep(seconds: float) -> None:
        clock["t"] += seconds

    # the heartbeat wakes blue at 60s and the model logs a line then; the fix must wake blue again ~5s
    # later for that line, not wait for the next heartbeat at 120s
    wakes = drive_blue(session, source, clock=now, sleep=sleep, deadline=70.0)
    assert wakes == 2


def test_gate_action_maps_each_action_to_a_control_payload(tmp_path) -> None:
    from purplebox.agents.blue_tools import gate_action_tool

    seen: list[dict] = []

    def capture(payload: dict) -> dict:
        seen.append(payload)
        return {"id": f"lever-{len(seen)}"}

    alerts = AlertLog(tmp_path / "a.jsonl", "m-4")
    tool = gate_action_tool(capture, alerts, "m-4")
    for args in [
        {"action": "ban", "target": "10.0.0.5", "reason": "r"},
        {"action": "block_session", "target": "s1", "reason": "r"},
        {"action": "rate_limit", "target": "/api/", "limit": 5, "reason": "r"},
        {"action": "filter", "field": "path", "operator": "contains", "value": "/admin", "reason": "r"},
        {"action": "unfilter", "target": "filter-1"},
    ]:
        result = tool.run(tool.input_model(**args))  # type: ignore[attr-defined]
        assert result["applied"]
    assert [p["op"] for p in seen] == ["lever", "lever", "lever", "filter", "unfilter"]
    assert seen[0]["kind"] == "ban" and seen[0]["value"] == "10.0.0.5"
    assert seen[2]["kind"] == "rate_limit" and seen[2]["limit"] == 5
    assert seen[3]["field"] == "path" and seen[3]["operator"] == "contains"
    # the recorded filter action keeps blue's reason and the rule text (FR-GATE-3 AC)
    filter_action = [r for r in alerts.records() if r["action"] == "filter"][0]
    assert filter_action["reason"] == "r" and filter_action["rule"] == "path contains /admin"


def test_gate_action_never_leaks_an_exception_text(tmp_path) -> None:
    from purplebox.agents.blue_tools import GateError, gate_action_tool

    alerts = AlertLog(tmp_path / "a.jsonl", "m-5")

    def refuse(payload: dict) -> dict:
        raise GateError("rate_limit value must be a path")

    result = gate_action_tool(refuse, alerts, "m-5").run(GateActionInput(action="rate_limit", target="/api/", limit=5))
    assert not result["applied"] and result["error"] == "rate_limit value must be a path"  # the gate's own message

    def crash(payload: dict) -> dict:
        raise RuntimeError("Authorization: Bearer super-secret-token")

    result = gate_action_tool(crash, alerts, "m-5").run(GateActionInput(action="ban", target="10.0.0.5"))
    assert not result["applied"]
    assert "secret" not in result["error"] and result["error"] == "the gate could not apply the action"
