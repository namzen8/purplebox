"""M3.2: every model call writes one audit line, and no key reaches any file (FR-MDL-3, FR-MDL-4)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from purplebox.core.audit import AuditLog
from purplebox.core.schemas.config import ModelConfig
from purplebox.models.client import ModelClient

FAKE_KEY = "sk-fake-SECRET-012345678901234567890"


def _response() -> SimpleNamespace:
    message = SimpleNamespace(content="the answer is 5", tool_calls=None)
    usage = SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15)
    response = SimpleNamespace(choices=[SimpleNamespace(message=message)], usage=usage)
    response._hidden_params = {"response_cost": 0.0002}
    return response


def _fake(**_: Any) -> SimpleNamespace:
    return _response()


def test_a_model_call_writes_one_audit_line(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "audit.jsonl", match_id="m1")
    client = ModelClient(ModelConfig(provider="anthropic", model="claude-5"), _fake, role="red", audit=audit)
    client.call([{"role": "user", "content": "What is 2+3?"}])

    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["actor"] == "red" and record["kind"] == "model_call"
    payload = record["payload"]
    assert payload["provider"] == "anthropic" and payload["model"] == "claude-5"
    assert payload["response"]["text"] == "the answer is 5"
    assert payload["tokens"] == {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    assert payload["cost_usd"] == 0.0002 and "latency_ms" in payload


def test_no_key_reaches_any_file(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    audit = AuditLog(tmp_path / "audit.jsonl", match_id="m1")
    client = ModelClient(ModelConfig(provider="anthropic", model="claude-5"), _fake, role="red", audit=audit)
    # a prompt that itself carries a secret must be masked when written
    client.call([{"role": "user", "content": f"my key is {FAKE_KEY}, authorization: Bearer {FAKE_KEY}"}])

    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert FAKE_KEY not in path.read_text(), f"key leaked into {path}"
