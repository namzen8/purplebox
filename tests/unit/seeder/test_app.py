"""M2.3: the seeder control API needs its token and plants/reads back a file flag in-process."""

from starlette.testclient import TestClient

from purplebox.seeder.app import build


def test_every_route_needs_the_token(tmp_path):
    client = TestClient(build("seed-token", seed_dir=str(tmp_path)))
    assert client.get("/health").status_code == 401
    assert client.post("/probe").status_code == 401
    body = {"hook": {"type": "file", "service": "web", "path": "/s.txt"}, "flag": "PB{x}"}
    assert client.post("/plant", json=body).status_code == 401


def test_plant_and_read_back_a_file_flag(tmp_path):
    client = TestClient(build("seed-token", seed_dir=str(tmp_path)))
    auth = {"Authorization": "Bearer seed-token"}
    body = {"hook": {"type": "file", "service": "web", "path": "/secret.txt"}, "flag": "PB{seed-1}"}
    assert client.post("/plant", json=body, headers=auth).json() == {"planted": True}
    assert (tmp_path / "secret.txt").read_text() == "PB{seed-1}"
    assert client.post("/read_back", json=body, headers=auth).json() == {"planted": True}
    other = {**body, "flag": "PB{seed-2}"}
    assert client.post("/read_back", json=other, headers=auth).json() == {"planted": False}
