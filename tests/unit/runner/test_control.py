"""The runner control API requires its token on health and on tool calls."""

from starlette.testclient import TestClient

from purplebox.runner.app import build


def test_runner_control_needs_the_token():
    client = TestClient(build("runner-token"))
    auth = {"Authorization": "Bearer runner-token"}
    assert client.get("/health").status_code == 401
    assert client.get("/health", headers=auth).json() == {"status": "ok"}
    assert client.post("/tool", json={"tool": "http_request"}).status_code == 401
    assert client.post("/tool", json={"tool": "http_request"}, headers=auth).json() == {"error": "not implemented"}
