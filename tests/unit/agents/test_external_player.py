"""M12.1a: the external-player Model adapter feeds a client's tool calls through the ordinary agent
loop, so budgets, schema validation and audit apply, and the match-over path releases the client."""

from __future__ import annotations

import json
import threading

import pytest
from pydantic import BaseModel, ConfigDict

from purplebox.agents.budget import BudgetTracker
from purplebox.agents.external_player import ExternalPlayer, MatchOver
from purplebox.agents.runtime import AgentRun, run_agent
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.core.schemas.config import Budgets


class EchoIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    x: int


class EchoOut(BaseModel):
    model_config = ConfigDict(extra="allow")


def _registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(Tool("echo", "Echo x back.", EchoIn, EchoOut, lambda a: {"got": a.x}))
    return registry


def _run_in_thread(player: ExternalPlayer, **kw) -> tuple[threading.Thread, list[AgentRun]]:
    out: list[AgentRun] = []

    def go() -> None:
        try:
            out.append(run_agent(player, "sys", "goal", _registry(), on_step=player.deliver, **kw))
        finally:
            player.close()

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread, out


def test_submit_runs_the_tool_and_returns_its_result() -> None:
    player = ExternalPlayer(deadline=lambda: 5.0)
    thread, out = _run_in_thread(player, max_turns=10)
    assert player.submit("echo", json.dumps({"x": 7})) == {"got": 7}
    assert player.submit("echo", json.dumps({"x": 8})) == {"got": 8}
    player.close()
    thread.join(timeout=5)
    assert not thread.is_alive()


def test_schema_invalid_call_returns_an_error_not_a_crash() -> None:
    player = ExternalPlayer(deadline=lambda: 5.0)
    thread, out = _run_in_thread(player, max_turns=10)
    result = player.submit("echo", json.dumps({"x": "not-an-int"}))
    assert "error" in result  # the registry validated the input and returned an error to the client
    player.close()
    thread.join(timeout=5)


def test_last_allowed_call_returns_then_the_next_is_refused() -> None:
    # max_turns=1: exactly one tool call is served; its result still comes back (delivered from
    # on_step), and the next submit gets a clean match-over refusal rather than hanging.
    player = ExternalPlayer(deadline=lambda: 5.0)
    thread, out = _run_in_thread(player, max_turns=1)
    assert player.submit("echo", json.dumps({"x": 1})) == {"got": 1}
    with pytest.raises(MatchOver):
        player.submit("echo", json.dumps({"x": 2}))
    thread.join(timeout=5)
    assert out and out[0].stop_reason == "max_turns"


def test_a_call_over_budget_is_refused() -> None:
    budget = BudgetTracker(Budgets(max_tool_calls=1))
    player = ExternalPlayer(deadline=lambda: 5.0)
    thread, out = _run_in_thread(player, max_turns=40, budget=budget)
    assert player.submit("echo", json.dumps({"x": 1})) == {"got": 1}  # first call is within budget
    with pytest.raises(MatchOver):  # the tool-call budget is spent; the loop stops, releasing the client
        player.submit("echo", json.dumps({"x": 2}))
    thread.join(timeout=5)
    assert out and out[0].stop_reason == "budget_tool_calls"


def test_deadline_passing_ends_the_run() -> None:
    player = ExternalPlayer(deadline=lambda: -1.0)  # already out of time
    thread, out = _run_in_thread(player, max_turns=10)
    thread.join(timeout=5)
    assert not thread.is_alive()
    with pytest.raises(MatchOver):
        player.submit("echo", json.dumps({"x": 1}))
