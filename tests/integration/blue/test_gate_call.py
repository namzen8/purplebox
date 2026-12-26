"""M6.5a: blue's gate_action transport driven against the real gate control API (no Docker).

A fake exec routes gate_call_via_controller's POST to an in-process control app wired to real lever and
filter books with the gate's judge-only lever log. A valid action creates the lever and logs a
kind=lever row; the gate's 400 for a bad filter comes back as a GateError.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from purplebox.agents.blue_tools import GateError
from purplebox.controller.match import gate_call_via_controller
from purplebox.gate.control import build
from purplebox.gate.filters import FilterBook
from purplebox.gate.flags import FlagLog
from purplebox.gate.levers import LeverBook
from purplebox.judge.rejudge import _levers


def _exec_to(client: TestClient):
    auth = {"Authorization": "Bearer t", "Content-Type": "application/json"}

    def exec_fn(service: str, code: str, *args: str, stdin: str = "", timeout: float = 60.0) -> str:
        resp = client.post("/" + args[0], headers=auth, content=stdin)
        if resp.status_code >= 400:  # the gate's HTTPError, as _GATE_POST would envelope it
            return json.dumps({"error": resp.json().get("detail", ""), "status": resp.status_code})
        return resp.text

    return exec_fn


def _app(judge_dir: Path) -> TestClient:
    log = FlagLog(judge_dir)
    levers, filters = LeverBook(), FilterBook()
    levers.journal = log.lever
    filters.journal = log.lever
    app = build(
        "t",
        reset=lambda seed: None,
        add_lever=levers.add,
        remove_lever=levers.remove,
        add_filter=filters.add,
        remove_filter=filters.remove,
    )
    return TestClient(app)


def test_a_ban_through_the_real_control_api_creates_and_logs_the_lever(tmp_path: Path) -> None:
    call = gate_call_via_controller(_exec_to(_app(tmp_path)))
    out = call({"op": "lever", "kind": "ban", "value": "10.9.9.9", "reason": "probe", "limit": None, "ttl_s": None})
    assert out["kind"] == "ban"
    levers = _levers(tmp_path)  # the judge rebuilds the interval from the gate's own log
    assert len(levers) == 1
    assert next(iter(levers.values())).target == "10.9.9.9"


def test_a_bad_filter_operator_comes_back_as_a_gate_error(tmp_path: Path) -> None:
    call = gate_call_via_controller(_exec_to(_app(tmp_path)))
    with pytest.raises(GateError):
        call({"op": "filter", "field": "path", "operator": "nope", "value": "/x", "ttl_s": None})
