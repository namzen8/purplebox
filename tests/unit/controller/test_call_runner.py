"""M4.10 robustness: one slow or stuck runner call becomes a tool error for red, never a match abort.

A real long DeepSeek red run failed because a single runner tool call did not answer within the
control-call timeout and the raised exception aborted (and unjudged) the whole match. _call_runner now
turns a timeout or control-call failure into an {"error": ...} result that red reads as a tool error.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any

import pytest

from purplebox.controller import match


def test_a_normal_runner_reply_is_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    def ok(service: str, code: str, *args: str, stdin: str = "", timeout: float = 60.0) -> str:
        return json.dumps({"status": 200, "request_id": "abc"})

    monkeypatch.setattr(match, "_exec", ok)
    assert match._call_runner({"tool": "http_request"}) == {"status": 200, "request_id": "abc"}


def test_a_runner_timeout_becomes_a_tool_error_not_an_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    def hang(service: str, code: str, *args: str, stdin: str = "", timeout: float = 60.0) -> str:
        raise subprocess.TimeoutExpired(cmd="python3 -c", timeout=timeout)

    monkeypatch.setattr(match, "_exec", hang)
    out = match._call_runner({"tool": "http_request"})
    assert "error" in out and "did not answer" in out["error"]  # red reads this as a tool error and goes on


def test_a_control_call_failure_becomes_a_tool_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(service: str, code: str, *args: str, stdin: str = "", timeout: float = 60.0) -> str:
        raise RuntimeError("in-container exec failed (1): boom")

    monkeypatch.setattr(match, "_exec", fail)
    out = match._call_runner({"tool": "http_request"})
    assert "error" in out
