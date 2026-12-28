"""M3.5: every turn of a fake run becomes a steps.jsonl line that validates against the Step schema."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from purplebox.agents.runtime import run_agent
from purplebox.agents.steps import StepLog, summarize
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.core.schemas.match import Step
from purplebox.models.client import ModelReply, ToolCall


class AddInput(BaseModel):
    a: int
    b: int


class AddOutput(BaseModel):
    sum: int


@dataclass
class ScriptedModel:
    replies: list[ModelReply]
    calls: int = field(default=0)

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        reply = self.replies[self.calls]
        self.calls += 1
        return reply


def test_a_fake_run_writes_valid_step_lines(tmp_path: Path) -> None:
    registry = ToolRegistry()
    registry.register(Tool("add", "Add two integers.", AddInput, AddOutput, lambda a: {"sum": a.a + a.b}))
    model = ScriptedModel(
        [
            ModelReply("first", [ToolCall("c1", "add", '{"a": 1, "b": 1}')]),
            ModelReply("second", [ToolCall("c2", "add", '{"a": 2, "b": 2}')]),
            ModelReply("done", []),
        ]
    )
    run = run_agent(model, "system", "add some numbers", registry)

    log = StepLog(tmp_path / "steps.jsonl", match_id="m1", side="red")
    for step in run.steps:
        log.append(
            turn=step.turn, intent=step.intent, tool=step.tool, input=step.input, result=step.result, tokens=3, ms=4
        )

    lines = (tmp_path / "steps.jsonl").read_text().splitlines()
    assert len(lines) == len(run.steps) == 2
    parsed = [Step.model_validate_json(line) for line in lines]  # raises if any line is not a valid Step
    assert [s.tool for s in parsed] == ["add", "add"]
    assert parsed[0].side == "red" and parsed[0].match_id == "m1" and parsed[0].tokens == 3


def test_summarize_truncates_a_large_result() -> None:
    small = {"a": 1}
    assert summarize(small) == small
    big = {"blob": "x" * 2000}
    out = summarize(big)
    assert out["truncated"] is True and len(out["summary"]) <= 800
