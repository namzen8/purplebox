"""The gate writes one complete JSON log line per request and never logs response bodies."""

import json

import httpx
from starlette.testclient import TestClient

from purplebox.gate.app import build
from purplebox.gate.logging import session_hash

FIELDS = {
    "ts",
    "request_id",
    "src_ip",
    "session_hash",
    "method",
    "host",
    "path",
    "query",
    "status",
    "req_bytes",
    "resp_bytes",
    "user_agent",
    "latency_ms",
    "blocked_by",
    "body",
}


def _client() -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"SECRET-RESPONSE-BODY")

    return httpx.AsyncClient(base_url="http://target:8000", transport=httpx.MockTransport(handler))


def test_session_hash_is_keyed_and_empty_without_a_session():
    with_token = session_hash("k", {"authorization": "Bearer abc"})
    assert len(with_token) == 16 and "abc" not in with_token
    assert session_hash("k", {"cookie": "a=1; session=abc"}) == with_token
    assert session_hash("other", {"authorization": "Bearer abc"}) != with_token
    assert session_hash("k", {}) == ""


def test_one_full_log_line_per_request_with_a_request_id(tmp_path):
    app = build("http://target:8000", client=_client(), log_dir=str(tmp_path), session_key="k")
    big = "x" * 5000
    with TestClient(app) as test:
        response = test.post(
            "/api/login?m=1",
            content=big.encode(),
            headers={"Authorization": "Bearer tok", "User-Agent": "probe/1", "Content-Type": "text/plain"},
        )
    assert "x-request-id" in response.headers
    lines = (tmp_path / "gate.jsonl").read_text().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert set(record) == FIELDS
    assert record["request_id"] == response.headers["x-request-id"]
    assert (record["method"], record["path"], record["query"], record["status"]) == ("POST", "/api/login", "m=1", 200)
    assert record["session_hash"] and record["user_agent"] == "probe/1" and record["blocked_by"] == ""
    assert record["req_bytes"] == 5000 and len(record["body"]) == 2048  # body cut to 2 KB
    assert "SECRET-RESPONSE-BODY" not in lines[0]  # response bodies are never logged
