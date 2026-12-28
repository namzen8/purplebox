"""M4.1: the agent-side http_request tool validates input and routes the call to the runner."""

from __future__ import annotations

from typing import Any

from purplebox.agents.red_tools import http_request_tool
from purplebox.agents.tools import ToolRegistry


def test_http_request_tool_routes_a_valid_call_to_the_runner() -> None:
    sent: dict[str, Any] = {}

    def send(body: dict[str, Any]) -> dict[str, Any]:
        sent.update(body)
        return {"status": 200, "request_id": "r1"}

    registry = ToolRegistry()
    registry.register(http_request_tool(send))
    ok, result = registry.invoke("http_request", '{"method": "GET", "url": "http://gate:8080/api/products"}')
    assert ok and result["status"] == 200 and result["request_id"] == "r1"
    assert sent == {
        "tool": "http_request",
        "method": "GET",
        "url": "http://gate:8080/api/products",
        "headers": {},
        "body": None,
    }


def test_http_request_requires_a_url() -> None:
    registry = ToolRegistry()
    registry.register(http_request_tool(lambda body: {}))
    ok, result = registry.invoke("http_request", "{}")
    assert ok is False and "invalid input" in result["error"]
