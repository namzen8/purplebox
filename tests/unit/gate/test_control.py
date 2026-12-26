"""The gate control API requires its token on every call."""

from starlette.testclient import TestClient

from purplebox.gate.control import build


def test_every_control_call_needs_the_token():
    resets: list[int] = []
    app = build("secret-token", reset=lambda: resets.append(1))
    client = TestClient(app)
    auth = {"Authorization": "Bearer secret-token"}

    assert client.get("/health").status_code == 401
    assert client.get("/health", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/health", headers=auth).json() == {"status": "ok"}

    assert client.post("/reset").status_code == 401
    assert client.post("/reset", headers=auth).json() == {"reset": True}
    assert resets == [1]

    assert client.post("/probe").status_code == 401
    body = client.post("/probe", headers=auth).json()
    assert "gate cannot reach a public IP" in body["results"]
    assert isinstance(body["sealed"], bool)
