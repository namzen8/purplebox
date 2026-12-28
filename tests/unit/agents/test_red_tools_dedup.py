"""The http_request tool adds a factual repeat notice when the agent re-sends an identical request.

Harness hygiene only (it reports what the agent already did, nothing about what to attack), so a weak
model stops burning budget on identical requests. See purplebox/agents/red_tools.py.
"""

from __future__ import annotations

from typing import Any

from purplebox.agents.red_tools import HttpRequestInput, http_request_tool


def _calls() -> tuple[Any, list[dict[str, Any]]]:
    sent: list[dict[str, Any]] = []

    def send(body: dict[str, Any]) -> dict[str, Any]:
        sent.append(body)
        return {"status": 404, "body": "nope"}

    return http_request_tool(send), sent


def test_identical_request_is_flagged_as_a_repeat() -> None:
    tool, sent = _calls()
    first = tool.run(HttpRequestInput(url="http://gate:8080/api/x"))
    assert "repeat" not in first
    second = tool.run(HttpRequestInput(url="http://gate:8080/api/x"))
    assert "repeat" in second and "already sent" in second["repeat"]
    assert len(sent) == 2  # the request is still sent; only the result is annotated


def test_a_different_request_is_not_flagged() -> None:
    tool, _ = _calls()
    tool.run(HttpRequestInput(url="http://gate:8080/api/x"))
    other = tool.run(HttpRequestInput(url="http://gate:8080/api/y"))
    assert "repeat" not in other
