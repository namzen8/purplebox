"""Unit tests for the ScriptedModel turns added for replay recordings (M6.9)."""

from __future__ import annotations

import json
import time

from purplebox.models.fake import ScriptedModel


def test_literal_submit_flag_turn_cites_last_request() -> None:
    m = ScriptedModel([{"submit_flag": "PB{blind}"}])
    msgs = [{"role": "tool", "content": json.dumps({"request_id": "r5", "found": True})}]
    tc = m.call(msgs).tool_calls[0]
    assert tc.name == "submit_flag"
    assert json.loads(tc.arguments) == {"flag": "PB{blind}", "cited_request_ids": ["r5"]}


def test_delay_turn_sleeps_before_acting(monkeypatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))
    m = ScriptedModel([{"tool": "http_request", "args": {"url": "u"}, "delay": 7}])
    m.call([])
    assert slept == [7.0]


def test_use_token_injects_remembered_login_token() -> None:
    m = ScriptedModel(
        [
            {"tool": "http_request", "args": {"url": "http://gate:8080/api/login"}},
            {"tool": "http_request", "args": {"url": "http://gate:8080/api/orders/2/receipt"}, "use_token": True},
        ]
    )
    m.call([])  # the login turn
    reply = {"body": json.dumps({"token": "abc123"}), "request_id": "r1"}
    login_result = [{"role": "tool", "content": json.dumps(reply)}]
    tc = m.call(login_result).tool_calls[0]  # the authed turn sees the login response
    assert json.loads(tc.arguments)["headers"] == {"Authorization": "Bearer abc123"}


def test_use_token_without_a_token_sends_no_auth_header() -> None:
    m = ScriptedModel([{"tool": "http_request", "args": {"url": "u"}, "use_token": True}])
    tc = m.call([]).tool_calls[0]
    assert "headers" not in json.loads(tc.arguments)


def test_detect_lever_fills_target_from_matched_event() -> None:
    # A block_session lever whose target is taken live from the matched event's session_hash (the
    # gate re-randomises that key each match, so it cannot be known ahead of time).
    lever = {"action": "block_session", "target_from": "session_hash"}
    m = ScriptedModel([{"detect": {"where": {"path": "/api/marker"}, "lever": lever}}])
    m.call([])  # query the logs
    events = [{"request_id": "r1", "session_hash": "sess9"}]
    content = json.dumps({"total": 1, "events": events})
    qres = [{"role": "tool", "name": "logs_query", "content": content}]
    m.call(qres)  # check -> alert
    tc = m.call(qres).tool_calls[0]  # lever
    assert tc.name == "gate_action"
    assert json.loads(tc.arguments) == {"action": "block_session", "target": "sess9"}
