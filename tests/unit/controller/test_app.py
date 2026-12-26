"""The controller answers a health check (M1.11)."""

import pytest
from starlette.testclient import TestClient

from purplebox.controller.app import build


def test_health_is_open_and_ok():
    client = TestClient(build(token="test-token"))
    assert client.get("/health").json() == {"status": "ok"}


def test_build_refuses_without_a_token(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("PURPLEBOX_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="PURPLEBOX_TOKEN"):
        build()
