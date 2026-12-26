"""The controller answers a health check (M1.11)."""

from starlette.testclient import TestClient

from purplebox.controller.app import build


def test_health_is_open_and_ok():
    client = TestClient(build(token="test-token"))
    assert client.get("/health").json() == {"status": "ok"}
