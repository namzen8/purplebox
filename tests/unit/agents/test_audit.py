"""M6.5b: the model client records every model call's prompt and response to the audit log (rule 7),
and the reply carries the provider's token counts and cost so the budget tracker can see them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from purplebox.core.audit import AuditLog
from purplebox.core.schemas.config import ModelConfig
from purplebox.models.client import ModelClient


class _Resp:
    """An OpenAI-shaped completion response with usage and a hidden cost, as LiteLLM returns."""

    def __init__(self) -> None:
        self.choices = [{"message": {"content": "hello", "tool_calls": []}}]
        self.usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        self._hidden_params = {"response_cost": 0.002}


def test_model_call_is_audited_with_prompt_response_tokens_and_cost(tmp_path: Path) -> None:
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    client = ModelClient(
        ModelConfig(provider="ollama", model="x"), completion=lambda **k: _Resp(), role="red", audit=audit
    )
    reply = client.call([{"role": "user", "content": "hi"}])

    assert reply.tokens == {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    assert reply.cost_usd == 0.002

    rows = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    call_rows = [r for r in rows if r.get("kind") == "model_call"]
    assert len(call_rows) == 1
    payload: dict[str, Any] = call_rows[0]["payload"]
    assert payload["prompt"] == [{"role": "user", "content": "hi"}]
    assert payload["response"]["text"] == "hello"
    assert payload["tokens"]["total_tokens"] == 15
    assert payload["cost_usd"] == 0.002
