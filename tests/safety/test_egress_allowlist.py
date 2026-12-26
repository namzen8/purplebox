"""M1.12: the controller may reach only configured provider hosts; others are refused and audited."""

import httpx
import pytest

from purplebox.controller.egress import (
    EGRESS_BLOCKED,
    HOST_GATEWAY,
    EgressBlocked,
    build_allowlist,
    make_async_client,
)
from purplebox.core.audit import AuditLog


def _mock_inner() -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: httpx.Response(200, json={"ok": True}))


async def test_a_configured_provider_host_is_allowed():
    client = make_async_client(build_allowlist(["anthropic"]), inner=_mock_inner())
    response = await client.post("https://api.anthropic.com/v1/messages")
    assert response.status_code == 200
    await client.aclose()


async def test_any_other_host_is_refused_and_audited(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl", match_id="m1")
    client = make_async_client(build_allowlist(["anthropic"]), inner=_mock_inner(), audit=audit)
    with pytest.raises(EgressBlocked):
        await client.get("https://example.com/")
    await client.aclose()
    lines = audit.read()
    assert len(lines) == 1
    assert lines[0]["kind"] == EGRESS_BLOCKED
    assert lines[0]["payload"]["host"] == "example.com"


def test_ollama_permits_the_host_gateway():
    assert HOST_GATEWAY in build_allowlist(["ollama"])


def test_the_host_gateway_is_not_allowed_without_a_local_model():
    assert HOST_GATEWAY not in build_allowlist(["anthropic", "openai"])


def test_an_openai_compatible_base_url_host_is_allowed():
    allowed = build_allowlist(["openai-compatible"], base_urls=["https://llm.example.net:8443/v1"])
    assert "llm.example.net" in allowed
