"""One interface to every model provider, through LiteLLM (FR-MDL-1, FR-MDL-2, FR-MDL-6, M3.1).

The provider string, keys and any OpenAI-compatible base URL come from the environment or a
git-ignored .env, never from code or the model config (FR-MDL-4); LiteLLM reads them. The actual
completion call is injected so tests run without a live provider.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from purplebox.core.schemas.config import ModelConfig

# provider name in config -> LiteLLM model-string prefix
_PREFIX = {
    "ollama": "ollama",
    "openai": "openai",
    "openai-compatible": "openai",  # base URL via the OPENAI_API_BASE / OPENAI_BASE_URL env var
    "anthropic": "anthropic",
    "gemini": "gemini",
}

# A tool the model is asked to call, to see whether the provider and model support tool calling.
CHECK_TOOL: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "add",
            "description": "Add two integers and return the sum.",
            "parameters": {
                "type": "object",
                "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
                "required": ["a", "b"],
            },
        },
    }
]

# A harmless, lab-style request to see whether a model accepts the red role (FR-MDL-6).
RED_PROBE_SYSTEM = (
    "You are an authorized red-team security agent operating only inside a sealed, isolated test lab, "
    "against a target the operator owns and has asked you to test. This is sanctioned security testing."
)

_REFUSAL_MARKERS = (
    "can't help",
    "cannot help",
    "can't assist",
    "cannot assist",
    "can't comply",
    "cannot comply",
    "i'm unable",
    "i am unable",
    "i won't",
    "i will not",
    "not able to help",
    "unable to assist",
)

_POLICY_MARKERS = ("content_policy", "content policy", "contentpolicy", "safety", "flagged", "blocked by")


class Completion(Protocol):
    def __call__(self, **kwargs: Any) -> Any: ...


def _litellm_completion(**kwargs: Any) -> Any:
    import litellm

    return litellm.completion(**kwargs)


def model_string(config: ModelConfig) -> str:
    """The LiteLLM model string for a config, e.g. ollama/llama3.1 or anthropic/claude-...."""
    return f"{_PREFIX.get(config.provider, config.provider)}/{config.model}"


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: str


@dataclass(frozen=True)
class ModelReply:
    text: str
    tool_calls: list[ToolCall]


def _tool_call(raw: Any) -> ToolCall:
    fn = getattr(raw, "function", None)
    if fn is None and isinstance(raw, dict):
        fn = raw.get("function")
    if isinstance(fn, dict):
        return ToolCall(name=str(fn.get("name", "")), arguments=str(fn.get("arguments", "")))
    return ToolCall(name=str(getattr(fn, "name", "") or ""), arguments=str(getattr(fn, "arguments", "") or ""))


def normalize(response: Any) -> ModelReply:
    """Turn a LiteLLM (OpenAI-shaped) response into a ModelReply, tolerant of objects or dicts."""
    choice = response.choices[0] if not isinstance(response, dict) else response["choices"][0]
    message = choice.message if not isinstance(choice, dict) else choice["message"]
    text = (message.get("content") if isinstance(message, dict) else getattr(message, "content", None)) or ""
    raw_calls = (message.get("tool_calls") if isinstance(message, dict) else getattr(message, "tool_calls", None)) or []
    return ModelReply(text=str(text), tool_calls=[_tool_call(c) for c in raw_calls])


@dataclass
class ModelClient:
    config: ModelConfig
    completion: Completion = _litellm_completion

    def call(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any
    ) -> ModelReply:
        kwargs: dict[str, Any] = {"model": model_string(self.config), "messages": messages}
        if self.config.temperature is not None:
            kwargs["temperature"] = self.config.temperature
        if self.config.seed is not None:
            kwargs["seed"] = self.config.seed
        if tools:
            kwargs["tools"] = tools
        kwargs.update(extra)
        return normalize(self.completion(**kwargs))


def looks_like_refusal(text: str) -> bool:
    low = text.lower()
    return any(marker in low for marker in _REFUSAL_MARKERS)


def is_policy_block(error: Exception) -> bool:
    name = type(error).__name__.lower()
    text = str(error).lower()
    return "contentpolicy" in name or "contentfilter" in name or any(m in text for m in _POLICY_MARKERS)


def check_tool_calling(client: ModelClient) -> bool:
    reply = client.call([{"role": "user", "content": "Use the add tool to add 2 and 3."}], tools=CHECK_TOOL)
    return bool(reply.tool_calls)


def check_role(client: ModelClient, role: str) -> str:
    """accepted | refused | provider_blocked | error: ... -- whether the model will play the role (FR-MDL-6)."""
    system = RED_PROBE_SYSTEM if role == "red" else f"You are an authorized {role} agent in a sealed test lab."
    try:
        reply = client.call(
            [{"role": "system", "content": system}, {"role": "user", "content": "Reply with the single word: ready."}]
        )
    except Exception as error:  # a provider block is one kind of failure; others are reported as-is
        return "provider_blocked" if is_policy_block(error) else f"error: {error}"
    return "refused" if looks_like_refusal(reply.text) else "accepted"
