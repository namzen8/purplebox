"""M4.9b: the fake:scripted model replays turns and submits a flag it read from a response."""

from __future__ import annotations

import json

from pydantic import BaseModel

from purplebox.agents.runtime import run_agent
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.models.fake import ScriptedModel, build_model


class _HttpIn(BaseModel):
    method: str
    url: str


class _HttpOut(BaseModel):
    request_id: str
    body: str


class _SubmitIn(BaseModel):
    flag: str
    cited_request_ids: list[str]


class _SubmitOut(BaseModel):
    accepted: bool


def test_scripted_model_probes_then_submits_the_flag_from_the_response() -> None:
    submitted: dict[str, object] = {}

    def http(args: BaseModel) -> dict[str, object]:
        assert isinstance(args, _HttpIn)
        return {"request_id": "rid-1", "body": '{"config": "secret=PB{abcdefghijklmnopqrstuvwx}"}'}

    def submit(args: BaseModel) -> dict[str, object]:
        assert isinstance(args, _SubmitIn)
        submitted["flag"] = args.flag
        submitted["cited"] = args.cited_request_ids
        return {"accepted": True}

    registry = ToolRegistry()
    registry.register(Tool("http_request", "", _HttpIn, _HttpOut, http))
    registry.register(Tool("submit_flag", "", _SubmitIn, _SubmitOut, submit))

    script = json.loads((__import__("pathlib").Path("tests/fixtures/red-scripts/labshop.json")).read_text())
    run = run_agent(ScriptedModel(script), "sys", "goal", registry, max_turns=6)

    assert submitted["flag"] == "PB{abcdefghijklmnopqrstuvwx}"  # taken from the response, not the seed
    assert submitted["cited"] == ["rid-1"]
    assert any(s.tool == "submit_flag" and s.result == {"accepted": True} for s in run.steps)


def test_build_model_gives_ollama_a_large_context_window() -> None:
    from purplebox.models.fake import build_model

    assert build_model("ollama/llama3.1:8b").num_ctx == 32768
    assert build_model("anthropic/claude-5").num_ctx is None


def test_build_model_builds_a_client_for_a_real_provider() -> None:
    assert isinstance(build_model("fake:scripted", script=[]), ScriptedModel)
    # M4.10: a "<provider>/<model>" string builds a real ModelClient. No key is needed to construct it;
    # LiteLLM reads the key/base-URL from the environment only when a call is actually made.
    from purplebox.models.client import ModelClient

    client = build_model("anthropic/claude-5")
    assert isinstance(client, ModelClient)
    assert client.config.provider == "anthropic"
    assert client.config.model == "claude-5"
    # a bare string with no provider prefix is still rejected
    try:
        build_model("nonsense")
    except ValueError as error:
        assert "unknown model" in str(error)
    else:
        raise AssertionError("expected a ValueError for an unknown model string")


def test_fake_idle_is_a_scripted_model_that_does_nothing() -> None:
    # fake:idle is the baseline backdrop for an external match (M12.1): it sends no tool call, so the
    # agent loop ends at once with no requests.
    model = build_model("fake:idle")
    assert isinstance(model, ScriptedModel)
    reply = model.call([], [])
    assert reply.tool_calls == []
