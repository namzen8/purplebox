"""M6.5a: blue's gate_action reaches the gate control API through the controller (no Docker here).

gate_call_via_controller maps the action payload's op to the control endpoint, posts it through the
controller with a fake exec, and turns the gate's HTTP-error envelope into a GateError. The token is
never part of the payload the transport builds.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from purplebox.agents.blue_tools import AlertLog, GateActionInput, GateError, gate_action_tool
from purplebox.controller.match import gate_call_via_controller


def _fake_exec(reply: str) -> tuple[Any, list[dict[str, Any]]]:
    seen: list[dict[str, Any]] = []

    def exec_fn(service: str, code: str, *args: str, stdin: str = "", timeout: float = 60.0) -> str:
        seen.append({"service": service, "endpoint": args[0], "body": json.loads(stdin)})
        return reply

    return exec_fn, seen


def test_transport_posts_to_the_endpoint_named_by_op() -> None:
    exec_fn, seen = _fake_exec(json.dumps({"id": "lever-1", "kind": "ban"}))
    call = gate_call_via_controller(exec_fn)
    out = call({"op": "lever", "kind": "ban", "value": "10.0.0.9", "reason": "r", "limit": None, "ttl_s": None})
    assert out == {"id": "lever-1", "kind": "ban"}
    assert seen[0]["service"] == "controller"
    assert seen[0]["endpoint"] == "lever"  # the op named the control endpoint
    assert "op" not in seen[0]["body"]  # op is the route, not part of the posted body
    assert all("token" not in str(v).lower() for v in seen[0]["body"].values())


def test_transport_raises_gate_error_on_an_http_error_envelope() -> None:
    exec_fn, _ = _fake_exec(json.dumps({"error": "unknown filter operator 'bad'", "status": 400}))
    call = gate_call_via_controller(exec_fn)
    with pytest.raises(GateError) as caught:
        call({"op": "filter", "field": "path", "operator": "bad", "value": "/x", "ttl_s": None})
    assert "unknown filter operator" in caught.value.detail


def test_gate_action_reports_not_applied_when_nothing_matched(tmp_path: Any) -> None:
    exec_fn, _ = _fake_exec(json.dumps({"removed": 0}))
    alerts = AlertLog(tmp_path / "alerts.jsonl", "m1")
    tool = gate_action_tool(gate_call_via_controller(exec_fn), alerts, "m1")
    result = tool.run(GateActionInput(action="unban", target="10.0.0.9"))
    assert result == {"applied": False, "error": "nothing matched"}


def test_transport_raises_when_the_gate_does_not_answer() -> None:
    exec_fn, _ = _fake_exec("")  # a dead gate or failed exec leaves stdout empty
    call = gate_call_via_controller(exec_fn)
    with pytest.raises(GateError):
        call({"op": "lever", "kind": "ban", "value": "10.0.0.9", "reason": "", "limit": None, "ttl_s": None})
