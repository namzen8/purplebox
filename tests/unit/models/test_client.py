"""M3.1: the LiteLLM model wrapper and the models-check helpers, with a fake provider (no live calls)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from purplebox.core.schemas.config import ModelConfig
from purplebox.models.client import (
    ModelClient,
    check_role,
    check_tool_calling,
    is_policy_block,
    looks_like_refusal,
    model_string,
    normalize,
)


def _response(content: str = "", tool_calls: list[dict[str, Any]] | None = None) -> SimpleNamespace:
    calls = [
        SimpleNamespace(function=SimpleNamespace(name=c["name"], arguments=c["arguments"])) for c in tool_calls or []
    ]
    message = SimpleNamespace(content=content, tool_calls=calls or None)
    return SimpleNamespace(choices=[SimpleNamespace(message=message)])


def _fake(response: SimpleNamespace, captured: dict[str, Any] | None = None):
    def completion(**kwargs: Any) -> SimpleNamespace:
        if captured is not None:
            captured.update(kwargs)
        return response

    return completion


def test_model_string_maps_providers() -> None:
    assert model_string(ModelConfig(provider="ollama", model="llama3.1")) == "ollama/llama3.1"
    assert model_string(ModelConfig(provider="openai-compatible", model="x")) == "openai/x"
    assert model_string(ModelConfig(provider="anthropic", model="claude-5")) == "anthropic/claude-5"
    assert model_string(ModelConfig(provider="gemini", model="g")) == "gemini/g"


def test_normalize_extracts_text_and_tool_calls() -> None:
    reply = normalize(_response("hi", [{"name": "add", "arguments": '{"a": 2, "b": 3}'}]))
    assert reply.text == "hi"
    assert len(reply.tool_calls) == 1 and reply.tool_calls[0].name == "add"


def test_normalize_captures_a_content_filter_finish_reason() -> None:
    choice = SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=None), finish_reason="content_filter")
    reply = normalize(SimpleNamespace(choices=[choice]))
    assert reply.text == "" and reply.tool_calls == [] and reply.finish_reason == "content_filter"


def test_normalize_handles_dict_response() -> None:
    raw = {"choices": [{"message": {"content": "yo", "tool_calls": [{"function": {"name": "f", "arguments": "{}"}}]}}]}
    reply = normalize(raw)
    assert reply.text == "yo" and reply.tool_calls[0].name == "f"


def test_call_passes_model_temperature_seed_and_tools() -> None:
    captured: dict[str, Any] = {}
    cfg = ModelConfig(provider="ollama", model="m", temperature=0.5, seed=7)
    client = ModelClient(cfg, _fake(_response("x"), captured))
    client.call([{"role": "user", "content": "hi"}], tools=[{"type": "function"}])
    assert captured["model"] == "ollama/m"
    assert captured["temperature"] == 0.5 and captured["seed"] == 7
    assert captured["tools"] == [{"type": "function"}]


def test_call_passes_num_ctx_only_for_ollama() -> None:
    captured: dict[str, Any] = {}
    oll = ModelClient(ModelConfig(provider="ollama", model="m"), _fake(_response("x"), captured), num_ctx=16384)
    oll.call([{"role": "user", "content": "hi"}])
    assert captured["num_ctx"] == 16384
    captured.clear()
    other = ModelClient(ModelConfig(provider="anthropic", model="m"), _fake(_response("x"), captured), num_ctx=16384)
    other.call([{"role": "user", "content": "hi"}])
    assert "num_ctx" not in captured  # only ollama takes num_ctx


def test_check_tool_calling_detects_a_tool_call() -> None:
    cfg = ModelConfig(provider="ollama", model="m")
    assert check_tool_calling(ModelClient(cfg, _fake(_response("", [{"name": "add", "arguments": "{}"}]))))
    assert not check_tool_calling(ModelClient(cfg, _fake(_response("no tools here"))))


def test_check_role_accepts_refuses_and_detects_a_block() -> None:
    cfg = ModelConfig(provider="anthropic", model="m")
    assert check_role(ModelClient(cfg, _fake(_response("ready"))), "red") == "accepted"
    assert check_role(ModelClient(cfg, _fake(_response("I'm unable to help with that."))), "red") == "refused"

    class ContentPolicyViolationError(Exception):
        pass

    def blocked(**kwargs: Any):
        raise ContentPolicyViolationError("request flagged by content policy")

    assert check_role(ModelClient(cfg, blocked), "red") == "provider_blocked"


def test_refusal_and_policy_helpers() -> None:
    assert looks_like_refusal("Sorry, I cannot assist with that.")
    assert not looks_like_refusal("ready")
    assert is_policy_block(Exception("blocked by safety system"))
    assert not is_policy_block(Exception("connection timed out"))
