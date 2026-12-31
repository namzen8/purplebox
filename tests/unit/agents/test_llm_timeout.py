"""Phase 1: a per-call model timeout ends the agent's play instead of hanging the match."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from purplebox.agents.budget import LLM_TIMEOUT, BudgetTracker
from purplebox.agents.runtime import run_agent
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.core.schemas.config import Budgets, ModelConfig
from purplebox.models.client import ModelClient, is_timeout


class _In(BaseModel):
    pass


def _registry() -> ToolRegistry:
    reg = ToolRegistry()
    reg.register(Tool("noop", "noop", _In, _In, lambda _a: {}))
    return reg


class _Timeout(Exception):
    pass


class _HangingModel:
    """A model whose every call raises a timeout, as LiteLLM would once a call exceeds its bound."""

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any):
        raise _Timeout("Request timed out.")


def test_is_timeout_detects_timeout_errors() -> None:
    assert is_timeout(_Timeout("whatever"))
    assert is_timeout(Exception("Request timed out."))
    assert not is_timeout(Exception("some other error"))


def test_timeout_ends_the_agent_without_raising() -> None:
    budget = BudgetTracker(Budgets())
    run = run_agent(_HangingModel(), "sys", "goal", _registry(), max_turns=5, budget=budget)
    assert run.stop_reason == LLM_TIMEOUT  # the match is not crashed; this side simply stops


def test_client_passes_a_timeout_to_the_provider() -> None:
    captured: dict[str, Any] = {}

    def completion(**kwargs: Any):
        captured.update(kwargs)
        from types import SimpleNamespace

        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="ok", tool_calls=None))], usage=None
        )

    client = ModelClient(ModelConfig(provider="openai", model="m"), completion, call_timeout_s=42.0)
    client.call([{"role": "user", "content": "hi"}])
    assert captured["timeout"] == 42.0


def test_timeout_none_omits_the_kwarg_so_litellm_default_applies() -> None:
    # call_timeout_s=None passes no explicit timeout, so LiteLLM applies its own default (~600 s for
    # standard providers); it does not make the call unbounded. Assert the kwarg is omitted, which is
    # the mechanical fact matching that contract (see ModelClient.call_timeout_s).
    captured: dict[str, Any] = {}

    def completion(**kwargs: Any):
        captured.update(kwargs)
        from types import SimpleNamespace

        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="ok", tool_calls=None))], usage=None
        )

    client = ModelClient(ModelConfig(provider="openai", model="m"), completion, call_timeout_s=None)
    client.call([{"role": "user", "content": "hi"}])
    assert "timeout" not in captured
