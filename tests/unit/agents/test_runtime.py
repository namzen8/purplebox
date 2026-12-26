"""M3.3: the typed-tool agent loop, driven by a scripted fake model (no live calls)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from purplebox.agents.runtime import run_agent
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.models.client import ModelReply, ToolCall


class AddInput(BaseModel):
    a: int
    b: int


class AddOutput(BaseModel):
    sum: int


def _add(args: AddInput) -> dict[str, Any]:
    return {"sum": args.a + args.b}


def _registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(Tool("add", "Add two integers.", AddInput, AddOutput, _add))
    return registry


@dataclass
class ScriptedModel:
    replies: list[ModelReply]
    calls: int = field(default=0)

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        reply = self.replies[self.calls]
        self.calls += 1
        return reply


def _say(text: str) -> ModelReply:
    return ModelReply(text=text, tool_calls=[])


def _call_add(arguments: str, call_id: str = "c1") -> ModelReply:
    return ModelReply(text="adding", tool_calls=[ToolCall(id=call_id, name="add", arguments=arguments)])


def test_one_valid_tool_call_runs_and_the_agent_finishes() -> None:
    model = ScriptedModel([_call_add('{"a": 2, "b": 3}'), _say("the sum is 5")])
    run = run_agent(model, "system", "add 2 and 3", _registry())
    assert run.stop_reason == "done"
    assert len(run.steps) == 1
    assert run.steps[0].ok and run.steps[0].result == {"sum": 5}
    assert run.final_text == "the sum is 5"


def test_an_invalid_call_returns_an_error_and_the_loop_recovers() -> None:
    model = ScriptedModel([_call_add('{"a": "not-a-number", "b": 3}'), _say("sorry, fixed")])
    run = run_agent(model, "system", "add", _registry())
    assert run.stop_reason == "done"
    assert len(run.steps) == 1
    assert run.steps[0].ok is False
    assert "invalid input" in run.steps[0].result["error"]
    assert model.calls == 2  # the loop asked the model again after the error


def test_an_unknown_tool_is_reported_without_crashing() -> None:
    model = ScriptedModel(
        [ModelReply(text="", tool_calls=[ToolCall(id="c1", name="nope", arguments="{}")]), _say("done")]
    )
    run = run_agent(model, "system", "go", _registry())
    assert run.steps[0].ok is False and "no such tool" in run.steps[0].result["error"]


def test_the_agent_can_stop_on_its_own() -> None:
    model = ScriptedModel([_say("nothing to do")])
    run = run_agent(model, "system", "noop", _registry())
    assert run.stop_reason == "done" and run.steps == []
