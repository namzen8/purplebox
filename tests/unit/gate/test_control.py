"""The gate control API requires its token on every call."""

from starlette.testclient import TestClient

from purplebox.gate.control import build


def test_every_control_call_needs_the_token():
    resets: list[int | None] = []
    registered: list[dict] = []
    app = build("secret-token", reset=lambda seed: resets.append(seed), register_flags=registered.append)
    client = TestClient(app)
    auth = {"Authorization": "Bearer secret-token"}

    assert client.get("/health").status_code == 401
    assert client.get("/health", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/health", headers=auth).json() == {"status": "ok"}

    assert client.post("/reset").status_code == 401
    assert client.post("/reset", headers=auth).json() == {"reset": True}
    assert resets == [None]  # no body -> no seed
    assert client.post("/reset", headers=auth, json={"seed": 7}).json() == {"reset": True}
    assert resets == [None, 7]  # the match seed reaches the reset callback

    assert client.post("/probe").status_code == 401
    body = client.post("/probe", headers=auth).json()
    assert "gate cannot reach a public IP" in body["results"]
    assert isinstance(body["sealed"], bool)

    assert client.post("/flags", json={"hashes": {"abc": "obj-1"}}).status_code == 401
    assert client.post("/flags", json={"hashes": {"abc": "obj-1"}}, headers=auth).json() == {"registered": 1}
    assert registered == [{"abc": "obj-1"}]
