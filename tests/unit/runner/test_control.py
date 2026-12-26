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


def test_probe_needs_the_token_and_reports_the_forbidden_destinations():
    client = TestClient(build("runner-token"))
    assert client.post("/probe").status_code == 401
    body = client.post("/probe", headers={"Authorization": "Bearer runner-token"}).json()
    assert "runner cannot reach the target directly" in body["results"]
    assert isinstance(body["sealed"], bool)
