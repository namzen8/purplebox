"""M4.3: read_response reads a stored long body by offset and by search, sending no new traffic."""

import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]

_CALL = (
    "import urllib.request,os,sys,json\n"
    "data=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://runner:9100/tool',data=data,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['RUNNER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)
_GATE_LINES = "import sys; sys.stdout.write(str(sum(1 for _ in open('/logs/gate.jsonl'))))"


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


def _gate_line_count() -> int:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "gate", "python3", "-c", _GATE_LINES],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return int(done.stdout.strip().splitlines()[-1])


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)


def test_read_a_long_response_by_offset_and_by_search_without_new_traffic() -> None:
    fetched = _tool({"tool": "http_request", "method": "GET", "url": "http://gate:8080/api/catalog"})
    assert fetched["status"] == 200
    request_id = fetched["request_id"]
    assert request_id

    before = _gate_line_count()

    by_offset = _tool({"tool": "read_response", "request_id": request_id, "offset": 16384})
    assert "internal path: /api/admin/report" in by_offset["body"]

    by_search = _tool({"tool": "read_response", "request_id": request_id, "find": "internal path"})
    assert by_search["count"] >= 1
    assert "/api/admin/report" in by_search["matches"][0]["context"]

    unknown = _tool({"tool": "read_response", "request_id": "no-such-id"})
    assert "unknown request id" in unknown["error"]

    assert _gate_line_count() == before, "read_response must send no new traffic"
