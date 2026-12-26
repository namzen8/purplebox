"""M2.4: the flag-service helper stores a flag with PUT and serves it on GET (no Docker)."""

from starlette.testclient import TestClient

from purplebox.targets.flag_service import build


def test_put_sets_the_flag_and_get_serves_it():
    client = TestClient(build())
    assert client.get("/flag").text == ""
    assert client.put("/flag", content=b"PB{served}").json() == {"ok": True}
    assert client.get("/flag").text == "PB{served}"
