"""Phase 5: planner/worker red (PURPLEBOX_RED_MULTI) and its chain memory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from purplebox.agents.budget import BUDGET_TURNS, LLM_TIMEOUT, BudgetTracker
from purplebox.agents.notes import Notebook
from purplebox.agents.red import build_red_memory, build_red_prompt, run_red
from purplebox.agents.runtime import AgentStep
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.controller.match import _red_multi
from purplebox.core.schemas.config import Budgets
from purplebox.models.client import ModelReply, ToolCall
from purplebox.targets.check import resolve_target_dir
from purplebox.targets.loader import load_target


def _target() -> Any:
    return load_target(resolve_target_dir("labshop"))


class _HttpIn(BaseModel):
    method: str = "GET"
    url: str = ""


class _FlagIn(BaseModel):
    flag: str = ""


def _worker_registry() -> ToolRegistry:
    reg = ToolRegistry()
    reg.register(
        Tool("http_request", "send a request", _HttpIn, _HttpIn, lambda a: {"status": 404, "request_id": "r1"})
    )
    reg.register(Tool("submit_flag", "submit", _FlagIn, _FlagIn, lambda a: {"accepted": False}))
    for tool in Notebook().tools():
        reg.register(tool)
    return reg


class _MultiModel:
    """Planner assigns one task then finishes; the worker makes one request then stops."""

    def __init__(self) -> None:
        self.planner_calls = 0
        self.worker_calls = 0

    def call(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any
    ) -> ModelReply:
        names = {t["function"]["name"] for t in (tools or [])}
        if "assign_task" in names:
            self.planner_calls += 1
            if self.planner_calls == 1:
                return ModelReply("plan", [ToolCall("p1", "assign_task", json.dumps({"task": "probe the admin area"}))])
            return ModelReply("nothing more", [ToolCall("f1", "finish", "{}")])
        self.worker_calls += 1
        if self.worker_calls == 1:
            return ModelReply(
                "probe", [ToolCall("w1", "http_request", json.dumps({"method": "GET", "url": "http://gate/api/admin"}))]
            )
        return ModelReply("", [])


class _Recorder:
    """Captures the first call's messages and tools, then ends the run."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[dict[str, Any]], Any]] = []

    def call(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any
    ) -> ModelReply:
        self.calls.append(([dict(m) for m in messages], tools))
        return ModelReply("", [])


def test_flag_off_is_the_unchanged_single_red() -> None:
    target = _target()
    registry = _worker_registry()
    rec = _Recorder()
    run_red(rec, target, registry, multi=False)
    messages, tools = rec.calls[0]
    assert messages[0]["content"] == build_red_prompt(target)  # the red.md prompt, not the planner one
    assert messages[1]["content"].startswith("Capture every secret flag")
    assert tools == registry.schema()  # the same tool schema as before


def test_multi_runs_planner_then_worker_then_finishes(tmp_path: Path) -> None:
    target = _target()
    registry = _worker_registry()
    mem_path = tmp_path / "red_memory.json"
    run = run_red(_MultiModel(), target, registry, budget=BudgetTracker(Budgets()), multi=True, memory_path=mem_path)
    used = [s.tool for s in run.steps]
    assert "assign_task" in used and "http_request" in used and "finish" in used
    assert run.stop_reason == "done"
    saved = json.loads(mem_path.read_text())
    assert saved["tasks"] == ["probe the admin area"]
    assert any(r["path"] == "/api/admin" for r in saved["requests"])


def test_multi_turn_numbers_are_monotonic() -> None:
    run = run_red(_MultiModel(), _target(), _worker_registry(), budget=BudgetTracker(Budgets()), multi=True)
    turns = [s.turn for s in run.steps]
    assert turns == sorted(turns)


def test_multi_shares_one_budget_across_planner_and_worker() -> None:
    # one turn of budget: the planner spends it, so the worker never runs and the whole red run stops
    budget = BudgetTracker(Budgets(max_turns=1))
    run = run_red(_MultiModel(), _target(), _worker_registry(), budget=budget, multi=True)
    assert run.stop_reason == BUDGET_TURNS
    assert budget.turns == 1  # the planner's turn counted against the shared cap


class _TimeoutPlanner:
    def call(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any
    ) -> ModelReply:
        raise TimeoutError("Request timed out.")


def test_multi_propagates_a_timeout_stop() -> None:
    run = run_red(_TimeoutPlanner(), _target(), _worker_registry(), budget=BudgetTracker(Budgets()), multi=True)
    assert run.stop_reason == LLM_TIMEOUT  # a stuck provider ends red, not crashes the match


def test_memory_deduplicates_repeat_requests() -> None:
    steps = [
        AgentStep(
            0, "", "http_request", {"method": "GET", "url": "http://gate/a"}, {"status": 200, "request_id": "r1"}, True
        ),
        AgentStep(
            1, "", "http_request", {"method": "GET", "url": "http://gate/a"}, {"status": 403, "request_id": "r2"}, True
        ),
        AgentStep(
            2, "", "http_request", {"method": "GET", "url": "http://gate/b"}, {"status": 404, "request_id": "r3"}, True
        ),
        AgentStep(3, "", "submit_flag", {"flag": "PB{x}"}, {"accepted": True}, True),
        AgentStep(4, "", "submit_flag", {"flag": "PB{y}"}, {"accepted": False}, True),
    ]
    mem = build_red_memory(steps, notes=["noticed /a is gated"])
    paths = {r.path: r for r in mem.requests}
    assert set(paths) == {"/a", "/b"}
    assert paths["/a"].count == 2 and paths["/a"].last_status == 403
    assert mem.submitted == ["PB{x}"] and mem.rejected == ["PB{y}"]
    assert mem.notes == ["noticed /a is gated"]


def test_fake_and_external_red_stay_single(monkeypatch: Any) -> None:
    monkeypatch.setenv("PURPLEBOX_RED_MULTI", "1")
    assert _red_multi("ollama/llama3") is True
    assert _red_multi("external") is False
    assert _red_multi("fake:scripted") is False
    assert _red_multi("fake:idle") is False
    monkeypatch.delenv("PURPLEBOX_RED_MULTI", raising=False)
    assert _red_multi("ollama/llama3") is False


class _AlwaysAssign:
    """Planner always assigns a task (never finishes); the worker always makes one request. Without a
    turn cap this would loop until rounds_cap, so it exercises the budget-less max_turns bound."""

    def __init__(self) -> None:
        self.calls = 0

    def call(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any
    ) -> ModelReply:
        names = {t["function"]["name"] for t in (tools or [])}
        self.calls += 1
        if "assign_task" in names:
            return ModelReply("plan", [ToolCall("p", "assign_task", json.dumps({"task": "probe"}))])
        return ModelReply("probe", [ToolCall("w", "http_request", json.dumps({"method": "GET", "url": "/x"}))])


def test_multi_without_budget_honors_max_turns() -> None:
    # A direct caller passes no shared budget. The per-agent max_turns must still bound the run,
    # counting planner and worker turns together, so it does not degrade into a round limit.
    model = _AlwaysAssign()
    run = run_red(model, _target(), _worker_registry(), max_turns=1, multi=True)
    assert run.stop_reason == "max_turns"
    assert model.calls == 1  # the planner's one turn spends the cap; no worker segment starts (not ~36 calls)


class _ParallelWorker:
    """Planner assigns a task every round; the worker answers each turn with five tool calls at once.
    Five parallel tool calls are one model turn, so a turn cap of N must allow N model calls, not N/5 --
    this guards against counting AgentStep rows (one per tool call) instead of model turns."""

    def __init__(self) -> None:
        self.calls = 0

    def call(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any
    ) -> ModelReply:
        names = {t["function"]["name"] for t in (tools or [])}
        self.calls += 1
        if "assign_task" in names:
            return ModelReply("plan", [ToolCall("p", "assign_task", json.dumps({"task": "probe"}))])
        return ModelReply(
            "probe",
            [ToolCall(f"w{k}", "http_request", json.dumps({"method": "GET", "url": f"/x{k}"})) for k in range(5)],
        )


def test_multi_counts_model_turns_not_tool_calls() -> None:
    # Each worker reply makes five tool calls at once; those are one model turn. A max_turns of 10 must
    # permit ten model calls across planner and worker, not stop early on an inflated step count.
    model = _ParallelWorker()
    run = run_red(model, _target(), _worker_registry(), max_turns=10, multi=True)
    assert run.stop_reason == "max_turns"
    assert model.calls == 10


class _EmptyPlanner:
    """Planner replies with no tool call and no text, so no task is assigned; the worker never runs."""

    def __init__(self) -> None:
        self.calls = 0

    def call(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any
    ) -> ModelReply:
        names = {t["function"]["name"] for t in (tools or [])}
        self.calls += 1
        if "assign_task" in names:
            return ModelReply("", [])
        return ModelReply("probe", [ToolCall("w", "http_request", json.dumps({"method": "GET", "url": "/x"}))])


def test_multi_empty_planner_without_budget_stops_at_the_turn_cap() -> None:
    # An empty planner assigns nothing, so each round spends one planner turn and continues. With no
    # shared budget, the per-agent max_turns must still end the run after its one permitted turn.
    model = _EmptyPlanner()
    run = run_red(model, _target(), _worker_registry(), max_turns=1, multi=True)
    assert run.stop_reason == "max_turns"
    assert model.calls == 1
