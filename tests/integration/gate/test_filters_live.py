"""M5.3: filter rules take effect live -- a pattern blocks matching requests, expiry stops a rule,
and an invalid rule is refused. Needs Docker."""

import json
import subprocess
import time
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
_CTL = (
    "import urllib.request,urllib.error,os,sys\n"
    "body=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://gate:9000/'+sys.argv[1],data=body,method='POST',headers={\n"
    "  'Authorization':'Bearer '+os.environ['GATE_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "try:\n"
    "    r=urllib.request.urlopen(req,timeout=20); sys.stdout.write(str(r.status)+' '+r.read().decode())\n"
    "except urllib.error.HTTPError as e:\n"
    "    sys.stdout.write(str(e.code)+' '+e.read().decode())\n"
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


def _ctl(path: str, body: dict) -> tuple[int, dict]:
    out = _exec("controller", _CTL, path, stdin=json.dumps(body)).strip().splitlines()[-1]
    status, _, rest = out.partition(" ")
    return int(status), json.loads(rest)


def _get(url: str) -> int:
    return _tool({"tool": "http_request", "method": "GET", "url": url})["status"]


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)


def test_a_path_filter_blocks_matching_requests_only() -> None:
    _ctl("reset", {"seed": 1})
    status, created = _ctl("filter", {"field": "path", "operator": "contains", "value": "/api/admin"})
    assert status == 200 and created["id"]
    assert _get("http://gate:8080/api/admin/report") == 403
    assert _get("http://gate:8080/api/products") == 200


def test_an_expired_filter_stops_applying() -> None:
    _ctl("reset", {"seed": 1})
    _ctl("filter", {"field": "path", "operator": "contains", "value": "/api/products", "ttl_s": 1.0})
    assert _get("http://gate:8080/api/products") == 403
    time.sleep(1.3)
    assert _get("http://gate:8080/api/products") == 200


def test_an_invalid_filter_is_refused() -> None:
    _ctl("reset", {"seed": 1})
    status, _ = _ctl("filter", {"field": "query", "operator": "regex", "value": "("})
    assert status == 400
    status, _ = _ctl("filter", {"field": "path", "operator": "glob", "value": "x"})
    assert status == 400
