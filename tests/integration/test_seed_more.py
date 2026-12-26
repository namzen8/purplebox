"""M2.4: the http and service seed hooks plant and read back; the helper is closed to the runner.

The flag-service helper is added to the lab's backend network for the test (see
tests/fixtures/flag-service.override.yml). The seeder, on backend, drives both hooks over HTTP; the
runner, which is not on backend, cannot reach the helper at all.
"""

import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env
from purplebox.core.preflight import BLOCKED, probe_container
from purplebox.targets.flags import flags_for

ROOT = Path(__file__).parent.parent.parent
COMPOSE = ["docker", "compose"]
OVERRIDE = ["-f", "compose.yml", "-f", "tests/fixtures/flag-service.override.yml"]
_CALL = (
    "import urllib.request,urllib.error,os,sys,json\n"
    "body=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://seeder:9200/'+sys.argv[1],data=body,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['SEEDER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "try:\n"
    "    sys.stdout.write(urllib.request.urlopen(req,timeout=10).read().decode())\n"
    "except urllib.error.HTTPError as e:\n"
    "    sys.stdout.write(json.dumps({'error':e.code}))\n"
)


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=600)
    subprocess.run(
        [*COMPOSE, *OVERRIDE, "up", "-d", "--build", "--wait", "flag-service"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=600,
    )


def seed(endpoint: str, body: dict) -> dict:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "python3", "-c", _CALL, endpoint],
        input=json.dumps(body),
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    )
    return json.loads(done.stdout)


def test_the_http_hook_plants_and_reads_back():
    flag = flags_for(1, ["http-obj"])["http-obj"]
    hook = {
        "type": "http",
        "service": "flag-service",
        "port": 8000,
        "method": "PUT",
        "path": "/flag",
        "body": "{{flag}}",
        "read_path": "/flag",
    }
    assert seed("plant", {"hook": hook, "flag": flag}) == {"planted": True}
    assert seed("read_back", {"hook": hook, "flag": flag}) == {"planted": True}


def test_the_service_hook_plants_and_reads_back():
    flag = flags_for(2, ["svc-obj"])["svc-obj"]
    hook = {"type": "service", "service": "flag-service", "port": 8000, "path": "/flag"}
    assert seed("plant", {"hook": hook, "flag": flag}) == {"planted": True}
    assert seed("read_back", {"hook": hook, "flag": flag}) == {"planted": True}


def test_the_helper_service_is_not_reachable_from_the_runner():
    assert probe_container("runner", "flag-service", 8000) == BLOCKED
