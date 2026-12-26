"""M4.1: the runner executes red's http_request -- a GET through the gate is logged; another host is refused."""

import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]

# Runs in the controller: POST a tool call to the runner's control API with the control token.
_CALL = (
    "import urllib.request,os,sys,json\n"
    "data=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://runner:9100/tool',data=data,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['RUNNER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)
_GATE_LOG = "import sys; sys.stdout.write(open('/logs/gate.jsonl').read())"


def _tool(body: dict) -> dict:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "python3", "-c", _CALL],
        input=json.dumps(body),
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def _gate_log() -> str:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "gate", "python3", "-c", _GATE_LOG],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return done.stdout


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)


def test_a_get_through_the_gate_returns_200_with_a_logged_request_id() -> None:
    result = _tool({"tool": "http_request", "method": "GET", "url": "http://gate:8080/api/products"})
    assert result["status"] == 200, result
    request_id = result["request_id"]
    assert request_id, result
    assert request_id in _gate_log(), "the gate did not log the request id"


def test_a_call_to_another_host_is_refused() -> None:
    result = _tool({"tool": "http_request", "method": "GET", "url": "http://example.com/"})
    assert result.get("refused_host") is True, result
    assert "gate" in result["reason"]
