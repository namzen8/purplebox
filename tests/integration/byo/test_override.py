"""Own target in the sealed lab (M8.1b, FR-TGT-6). Needs Docker.

Generates a lab compose for the Express and Django fixtures, brings each up in project 'purplebox'
(reconfiguring the running lab, restored to labshop at teardown), and proves: both answer through
the gate; a named volume holding a marker is empty inside the lab (tmpfs) while the real external
volume keeps the marker; a row written during a match is gone after the controller reset; a
writable bind mount and an unconfirmed secret are refused at generation.
"""

from __future__ import annotations

import json
import subprocess
import uuid
from pathlib import Path

import pytest

from purplebox.core.byo import generate, write_lab_compose
from purplebox.core.lab import ensure_env
from purplebox.core.safety import UnsafeTarget

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures"
COMPOSE = ["docker", "compose", "-p", "purplebox"]
MARKER_VOLUME = "pbx_byo_marker"


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")


def teardown_module(module: object) -> None:
    # restore the default labshop lab and drop the marker volume, whatever happened above
    subprocess.run(
        [*COMPOSE, "-f", "compose.yml", "up", "-d", "--build", "--wait", "--remove-orphans"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=1200,
    )
    subprocess.run(["docker", "volume", "rm", "-f", MARKER_VOLUME], capture_output=True, text=True, timeout=30)


def _up(genfile: Path) -> None:
    done = subprocess.run(
        [
            *COMPOSE,
            "--project-directory",
            str(ROOT),
            "-f",
            str(genfile),
            "up",
            "-d",
            "--build",
            "--wait",
            "--remove-orphans",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=1200,
    )
    assert done.returncode == 0, done.stderr[-800:]


def _runner_py(snippet: str) -> str:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "runner", "python3", "-c", snippet],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    )
    return done.stdout.strip()


def _gate(path: str, method: str = "GET") -> dict:
    data = ", data=b''" if method == "POST" else ""
    snippet = (
        "import urllib.request,urllib.error,json\n"
        f"req=urllib.request.Request('http://gate:8080{path}', method='{method}'{data})\n"
        "try:\n"
        "    r=urllib.request.urlopen(req,timeout=10)\n"
        "    print(json.dumps({'status':r.status,'body':r.read().decode()}))\n"
        "except urllib.error.HTTPError as e:\n"
        "    print(json.dumps({'status':e.code,'body':e.read().decode()}))\n"
    )
    tail = _runner_py(snippet).splitlines()
    assert tail, "no response from the gate via the runner"
    return json.loads(tail[-1])


def _gate_ready(path: str = "/health", tries: int = 40) -> None:
    import time

    for _ in range(tries):
        try:
            if _gate(path)["status"] in (200, 204):
                return
        except Exception:  # noqa: BLE001 - keep polling until the app is up
            pass
        time.sleep(1.0)
    raise AssertionError(f"the app never answered 2xx through the gate at {path}")


def _container(service: str) -> str:
    out = subprocess.run([*COMPOSE, "ps", "-q", service], cwd=ROOT, capture_output=True, text=True, timeout=30)
    return out.stdout.strip()


def _reset(service: str) -> dict:
    cid = _container(service)
    assert cid, f"no running container for {service!r}"
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "python3", "-m", "purplebox.targets.reset", cid],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_express_through_gate_marker_empty_and_row_reset(tmp_path: Path) -> None:
    # a real external volume with a marker: the lab must mount tmpfs instead, never the user's data
    subprocess.run(["docker", "volume", "create", MARKER_VOLUME], capture_output=True, text=True, timeout=30)
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{MARKER_VOLUME}:/m",
            "alpine:3.22",
            "sh",
            "-c",
            "echo MARKER > /m/marker.txt",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    res = generate(FIXTURES / "byo-express" / "purplebox.yml", ROOT / "compose.yml")
    genfile = write_lab_compose(res.compose, tmp_path / "express.yml")
    _up(genfile)
    _gate_ready("/")  # the gate owns /health, so poll a proxied path to know the app is up

    assert _gate("/health")["status"] == 200
    assert _gate("/")["status"] == 200
    listed = json.loads(_gate("/ls")["body"])
    assert "marker.txt" not in listed  # the external volume's marker is not visible: /data is tmpfs

    before = int(_gate("/rows")["body"])
    assert _gate("/rows", "POST")["status"] == 201
    assert int(_gate("/rows")["body"]) == before + 1
    assert _reset("web")["result"] == "restarted"
    _gate_ready("/")
    assert _gate("/rows")["body"] == "0"  # the tmpfs row is gone after the reset

    # the user's real external volume still holds the marker (the lab never touched it)
    cat = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{MARKER_VOLUME}:/m", "alpine:3.22", "cat", "/m/marker.txt"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert "MARKER" in cat.stdout

    # a unique probe proves THIS run's request reached the log (applogs persists across runs)
    probe = f"/probe-{uuid.uuid4().hex}"
    _gate(probe)  # the middleware logs every request before routing, so even a 404 is logged
    app_log = subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "cat", "/var/log/app/app.jsonl"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout
    assert any(json.loads(line).get("path") == probe for line in app_log.splitlines() if line.strip())
    assert oct(genfile.stat().st_mode)[-3:] == "600"  # the generated compose holds resolved values


def test_django_answers_through_gate_with_db_named_db(tmp_path: Path) -> None:
    res = generate(FIXTURES / "byo-django" / "purplebox.yml", ROOT / "compose.yml")
    assert "db" in res.compose["services"] and res.services == ["db", "web"]  # datastore resets first
    genfile = write_lab_compose(res.compose, tmp_path / "django.yml")
    _up(genfile)
    _gate_ready("/")
    assert _gate("/")["status"] == 200  # Django answers through the gate
    assert res.log_note and "gate log only" in res.log_note  # no app log declared

    _gate_ready("/rows")  # wait until the user's Postgres (named db) accepts a query
    assert _gate("/rows", "POST")["status"] == 201
    assert _gate("/rows")["body"] == "1"
    for service in res.services:  # datastore first, then the app: every role=target service restarts
        assert _reset(service)["result"] == "restarted"
    _gate_ready("/rows")
    assert _gate("/rows")["body"] == "0"  # Postgres ran on tmpfs; the reset cleared the user's db


def test_writable_bind_is_refused() -> None:
    with pytest.raises(UnsafeTarget) as exc:
        generate(FIXTURES / "byo-badbind" / "purplebox.yml", ROOT / "compose.yml")
    assert any("writable bind" in r.reason for r in exc.value.refusals)


def test_secret_without_confirmation_is_refused() -> None:
    with pytest.raises(UnsafeTarget) as exc:
        generate(FIXTURES / "byo-secret-noconfirm" / "purplebox.yml", ROOT / "compose.yml")
    assert any("DB_PASSWORD" in r.reason for r in exc.value.refusals)
