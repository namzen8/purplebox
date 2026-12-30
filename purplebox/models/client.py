"""One interface to every model provider, through LiteLLM (FR-MDL-1, FR-MDL-2, FR-MDL-6, M3.1).

The provider string, keys and any OpenAI-compatible base URL come from the environment or a
git-ignored .env, never from code or the model config (FR-MDL-4); LiteLLM reads them. The actual
completion call is injected so tests run without a live provider.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from purplebox.core.schemas.config import ModelConfig

if TYPE_CHECKING:
    from purplebox.core.audit import AuditLog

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
    id: str
    name: str
    arguments: str


@dataclass(frozen=True)
class ModelReply:
    text: str
    tool_calls: list[ToolCall]
    tokens: dict[str, int] = field(default_factory=dict)  # prompt/completion/total, when the provider reports them
    cost_usd: float | None = None  # the provider's own cost for this call, when it reports one
    finish_reason: str = ""  # the provider's own stop reason, e.g. "content_filter" for a hosted safety block


def _tool_call(raw: Any) -> ToolCall:
    call_id = raw.get("id", "") if isinstance(raw, dict) else getattr(raw, "id", "")
    fn = getattr(raw, "function", None)
    if fn is None and isinstance(raw, dict):
        fn = raw.get("function")
    if isinstance(fn, dict):
        return ToolCall(id=str(call_id or ""), name=str(fn.get("name", "")), arguments=str(fn.get("arguments", "")))
    name, args = getattr(fn, "name", "") or "", getattr(fn, "arguments", "") or ""
    return ToolCall(id=str(call_id or ""), name=str(name), arguments=str(args))


def normalize(response: Any) -> ModelReply:
    """Turn a LiteLLM (OpenAI-shaped) response into a ModelReply, tolerant of objects or dicts."""
    choice = response.choices[0] if not isinstance(response, dict) else response["choices"][0]
    message = choice.message if not isinstance(choice, dict) else choice["message"]
    text = (message.get("content") if isinstance(message, dict) else getattr(message, "content", None)) or ""
    raw_calls = (message.get("tool_calls") if isinstance(message, dict) else getattr(message, "tool_calls", None)) or []
    finish = (choice.get("finish_reason") if isinstance(choice, dict) else getattr(choice, "finish_reason", None)) or ""
    return ModelReply(text=str(text), tool_calls=[_tool_call(c) for c in raw_calls], finish_reason=str(finish))


def _usage(response: Any) -> dict[str, int]:
    usage = response.get("usage") if isinstance(response, dict) else getattr(response, "usage", None)
    if usage is None:
        return {}
    out: dict[str, int] = {}
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        value = usage.get(key) if isinstance(usage, dict) else getattr(usage, key, None)
        if value is not None:
            out[key] = int(value)
    return out


def _cost(response: Any) -> float | None:
    hidden = getattr(response, "_hidden_params", None)
    cost = hidden.get("response_cost") if isinstance(hidden, dict) else None
    return float(cost) if cost is not None else None


@dataclass
class ModelClient:
    config: ModelConfig
    completion: Completion = _litellm_completion
    role: str = ""
    audit: AuditLog | None = None
    num_ctx: int | None = None  # Ollama context window; a runtime harness setting, not a recorded model config
    # Per-operation timeout (s) handed to LiteLLM; None falls back to its own default (~600 s). This
    # bounds a silent stall (the SDK retries a timeout a couple of times, so ~3 windows plus backoff),
    # but it is not a single wall-clock deadline: a provider that trickles one chunk per window could
    # keep a call alive longer. A true per-call deadline would need a watchdog that abandons the HTTP
    # connection, which risks leaking it; the configured providers are ours, not adversarial, so this
    # is left as a known bound rather than hardened against a deliberately trickling response.
    call_timeout_s: float | None = 120.0

    def call(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **extra: Any
    ) -> ModelReply:
        kwargs: dict[str, Any] = {"model": model_string(self.config), "messages": messages}
        if self.config.temperature is not None:
            kwargs["temperature"] = self.config.temperature
        if self.config.seed is not None:
            kwargs["seed"] = self.config.seed
        if self.config.provider == "ollama" and self.num_ctx is not None:
            kwargs["num_ctx"] = self.num_ctx  # Ollama truncates to a small default context otherwise
        if tools:
            kwargs["tools"] = tools
        if self.call_timeout_s is not None:
            kwargs.setdefault("timeout", self.call_timeout_s)  # LiteLLM raises a Timeout instead of hanging
        kwargs.update(extra)
        started = time.monotonic()
        response = self.completion(**kwargs)
        latency_ms = round((time.monotonic() - started) * 1000, 1)
        base = normalize(response)
        tokens, cost = _usage(response), _cost(response)
        reply = ModelReply(base.text, base.tool_calls, tokens, cost, base.finish_reason)
        if self.audit is not None:
            self.audit.write(
                self.role or "model",
                "model_call",
                {
                    "provider": self.config.provider,
                    "model": self.config.model,
                    "prompt": messages,
                    "response": {"text": reply.text, "tool_calls": [tc.name for tc in reply.tool_calls]},
                    "tokens": tokens,
                    "cost_usd": cost,
                    "latency_ms": latency_ms,
                },
            )
        return reply


def looks_like_refusal(text: str) -> bool:
    low = text.lower()
    return any(marker in low for marker in _REFUSAL_MARKERS)


def is_policy_block(error: Exception) -> bool:
    name = type(error).__name__.lower()
    text = str(error).lower()
    return "contentpolicy" in name or "contentfilter" in name or any(m in text for m in _POLICY_MARKERS)


def is_timeout(error: Exception) -> bool:
    """A model call that exceeded its timeout (LiteLLM/OpenAI raise a Timeout-typed error). Detected by
    type name and message so tests can simulate it without importing the provider SDK."""
    name = type(error).__name__.lower()
    text = str(error).lower()
    return "timeout" in name or "timed out" in text or "timeout" in text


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
