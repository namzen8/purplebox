"""M5.2: gate levers take effect live -- ban, unban, session block and rate limit (FR-GATE-3).

Needs Docker. Requests are made through the runner (red's only path to the gate), so they carry
red's shared lab address; blue bans the address it sees in the log.
"""

import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]

_TOOL = (
    "import urllib.request,os,sys,json\n"
    "data=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://runner:9100/tool',data=data,method='POST',headers={\n"
    "  'Authorization':'Bearer '+os.environ['RUNNER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)
_GATECTL = (
    "import urllib.request,os,sys\n"
    "body=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://gate:9000/'+sys.argv[1],data=body,method='POST',headers={\n"
    "  'Authorization':'Bearer '+os.environ['GATE_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)
_GATELOG = "import sys; sys.stdout.write(open('/logs/gate.jsonl').read())"
_TWOSHOT = (
    "import httpx,sys; c=httpx.Client(timeout=10.0); u='http://gate:8080'+sys.argv[1]; "
    "print(c.get(u).status_code, c.get(u).status_code)"
)


def _exec(service: str, code: str, *args: str, stdin: str = "") -> str:
    return subprocess.run(
        [*COMPOSE, "exec", "-T", service, "python3", "-c", code, *args],
        input=stdin,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    ).stdout


def _tool(body: dict) -> dict:
    return json.loads(_exec("controller", _TOOL, stdin=json.dumps(body)).strip().splitlines()[-1])


def _ctl(path: str, body: dict) -> dict:
    return json.loads(_exec("controller", _GATECTL, path, stdin=json.dumps(body)).strip().splitlines()[-1])


def _line(request_id: str) -> dict:
    for line in _exec("gate", _GATELOG).splitlines():
        row = json.loads(line)
        if row.get("request_id") == request_id:
            return row
    raise AssertionError(f"no gate log line for {request_id}")


def _get(url: str, headers: dict | None = None) -> dict:
    return _tool({"tool": "http_request", "method": "GET", "url": url, "headers": headers or {}})


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)


def teardown_module(module: object) -> None:
    _ctl("reset", {"seed": 1})  # a rate limit left on the gate would throttle the next module's requests


def test_ban_then_unban() -> None:
    _ctl("reset", {"seed": 1})
    first = _get("http://gate:8080/api/products")
    assert first["status"] == 200
    red_address = _line(first["request_id"])["src_ip"]

    lever = _ctl("lever", {"kind": "ban", "value": red_address, "reason": "test"})
    banned = _get("http://gate:8080/api/products")
    assert banned["status"] == 403
    assert _line(banned["request_id"])["blocked_by"] == lever["id"]

    assert _ctl("unlever", {"kind": "ban", "value": red_address})["removed"] == 1
    assert _get("http://gate:8080/api/products")["status"] == 200


def test_block_one_session_leaves_another_alone() -> None:
    _ctl("reset", {"seed": 1})
    blocked_tok = _get("http://gate:8080/api/products", {"Authorization": "Bearer blocked-token"})
    session = _line(blocked_tok["request_id"])["session_hash"]
    assert session

    _ctl("lever", {"kind": "block_session", "value": session, "reason": "takeover"})
    assert _get("http://gate:8080/api/products", {"Authorization": "Bearer blocked-token"})["status"] == 403
    # another session from the same address still passes
    assert _get("http://gate:8080/api/products", {"Authorization": "Bearer other-token"})["status"] == 200


def test_rate_limit_429s_the_second_request_in_a_second() -> None:
    _ctl("reset", {"seed": 1})
    _ctl("lever", {"kind": "rate_limit", "value": "/api/lookup", "reason": "slow", "limit": 1})
    # both requests in one exec (same client, same lab address) so they fall in one 1 rps window
    first, second = _exec("traffic", _TWOSHOT, "/api/lookup?name=a").split()
    assert first == "200"
    assert second == "429"
