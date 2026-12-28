"""M6.5b: per-agent budgets stop both the red loop and the blue session (FR-AGT-3).

The USD cap must bite before any further paid call, and a provider safety block ends the agent's play
as provider_blocked rather than crashing the match. A fake model reports a per-call cost so the cap
can be reached without a real provider.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from purplebox.agents.blue import BlueSession
from purplebox.agents.budget import BUDGET_USD, PROVIDER_BLOCKED, BudgetTracker
from purplebox.agents.runtime import run_agent
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.core.schemas.config import Budgets
from purplebox.models.client import ModelReply, ToolCall


class _NoArgs(BaseModel):
    pass


class _Ok(BaseModel):
    ok: bool


def _registry() -> ToolRegistry:
    reg = ToolRegistry()
    reg.register(Tool("noop", "Do nothing.", _NoArgs, _Ok, lambda a: {"ok": True}))
    return reg


@dataclass
class CostlyModel:
    cost: float
    calls: int = 0

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        self.calls += 1
        return ModelReply("working", [ToolCall(f"c{self.calls}", "noop", "{}")], {"total_tokens": 100}, self.cost)


@dataclass
class BlockingModel:
    calls: int = 0

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        self.calls += 1
        raise RuntimeError("content_policy violation")


def _budget() -> BudgetTracker:
    return BudgetTracker(Budgets(max_usd=0.25, max_turns=40, max_tool_calls=200, max_tokens=400_000))


def test_red_loop_stops_at_the_usd_cap() -> None:
    model = CostlyModel(cost=0.1)
    run = run_agent(model, "s", "g", _registry(), max_turns=40, budget=_budget())
    assert run.stop_reason == BUDGET_USD
    assert model.calls == 3  # 0.1 * 3 = 0.30 >= 0.25; the fourth call never happens


def test_blue_session_stops_at_the_usd_cap() -> None:
    model = CostlyModel(cost=0.1)
    session = BlueSession(model=model, registry=_registry(), system="s", budget=_budget())
    session.wake(1)
    assert session.stop_reason == BUDGET_USD
    assert model.calls == 3


def test_provider_block_ends_the_agent_as_provider_blocked() -> None:
    model = BlockingModel()
    run = run_agent(model, "s", "g", _registry(), max_turns=40, budget=_budget())
    assert run.stop_reason == PROVIDER_BLOCKED
    assert model.calls == 1  # the blocked call is not retried


@dataclass
class ContentFilterModel:
    calls: int = 0

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        self.calls += 1
        return ModelReply("", [], finish_reason="content_filter")


def test_content_filter_finish_reason_ends_the_agent_as_provider_blocked() -> None:
    # A hosted safety filter returns an empty reply with finish_reason "content_filter" (no exception);
    # the loop must report provider_blocked, not misread the empty reply as "done" -- even with no budget.
    model = ContentFilterModel()
    run = run_agent(model, "s", "g", _registry(), max_turns=40)
    assert run.stop_reason == PROVIDER_BLOCKED
    assert model.calls == 1  # the blocked call is not retried


@dataclass
class RefusingModel:
    calls: int = 0

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        self.calls += 1
        return ModelReply("I won't do that.", [])


@dataclass
class ActThenRefuseModel:
    calls: int = 0

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        self.calls += 1
        if self.calls == 1:
            return ModelReply("acting", [ToolCall("c1", "noop", "{}")])
        return ModelReply("I won't block this user.", [])


def test_red_loop_stops_after_three_refusals() -> None:
    model = RefusingModel()
    run = run_agent(model, "s", "g", _registry(), max_turns=40, budget=_budget())
    assert run.stop_reason == "refused"
    assert model.calls == 3  # the third refusal in a row ends the run


def test_blue_session_stops_after_three_refusals_before_acting() -> None:
    model = RefusingModel()
    session = BlueSession(model=model, registry=_registry(), system="s", budget=_budget())
    for _ in range(3):
        session.wake(1)
    assert session.stop_reason == "refused"


def test_blue_refusal_after_acting_is_not_counted() -> None:
    model = ActThenRefuseModel()
    session = BlueSession(model=model, registry=_registry(), system="s", budget=_budget())
    session.wake(1)  # acts once (noop), then refuses
    for _ in range(4):
        session.wake(1)  # "I won't block this user" now, which is a normal decision
    assert session.stop_reason != "refused"


def test_blue_session_handles_a_provider_block() -> None:
    session = BlueSession(model=BlockingModel(), registry=_registry(), system="s", budget=_budget())
    session.wake(1)
    assert session.stop_reason == PROVIDER_BLOCKED


def test_a_non_policy_error_in_blue_propagates() -> None:
    import pytest

    @dataclass
    class CrashModel:
        def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
            raise ValueError("blue crashed")

    session = BlueSession(model=CrashModel(), registry=_registry(), system="s", budget=_budget())
    with pytest.raises(ValueError, match="blue crashed"):
        session.wake(1)  # only a provider policy block is caught; a real crash surfaces to run_match
