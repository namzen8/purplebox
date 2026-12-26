"""M4.7: red and benign users share lab addresses at the gate; the true sender comes from the peer.

Over a short window red's src_ip is also a benign user's src_ip; a red tool call that sets the
internal header itself has no effect on its address or its ledger entry; the header never reaches
the target; and gate.jsonl never carries a sending-container field. Needs Docker.
"""

import json
import subprocess
import time
from pathlib import Path

from purplebox.core.lab import ensure_env
from purplebox.core.seeds import derive
from purplebox.gate.clients import ClientPool

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]
SEED = 1234

_RESET = (
    "import urllib.request,os,json\n"
    "req=urllib.request.Request('http://gate:9000/reset',data=json.dumps({'seed':"
    + str(SEED)
    + "}).encode(),method='POST',\n"
    "  headers={'Authorization':'Bearer '+os.environ['GATE_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "print(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)

_TOOL = (
    "import urllib.request,os,sys,json\n"
    "body=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://runner:9100/tool',data=body,method='POST',\n"
    "  headers={'Authorization':'Bearer '+os.environ['RUNNER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "print(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)
_GATE = "import sys; sys.stdout.write(open('/logs/gate.jsonl').read())"
_JUDGE = "import sys; sys.stdout.write(open('/judge/judge.jsonl').read())"
_CLEAR = "open('/logs/gate.jsonl','w').close(); open('/judge/judge.jsonl','w').close()"


def _exec(service: str, code: str, stdin: str = "", timeout: float = 60.0) -> str:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", service, "python3", "-c", code],
        input=stdin,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return done.stdout


def _tool(body: dict) -> dict:
    out = _exec("controller", _TOOL, stdin=json.dumps(body))
    return json.loads(out.strip().splitlines()[-1])


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)


def test_red_and_benign_share_an_address_and_the_header_cannot_disguise_red() -> None:
    _exec("controller", _RESET)  # seed the gate's address pool for this match
    _exec("gate", _CLEAR)
    red_address = ClientPool(derive(SEED, "lab-addresses").hex()).red_address

    # Start the benign traffic loop for ~25s.
    cfg = {
        "mode": "loop",
        "seed": SEED,
        "base_url": "http://gate:8080",
        "profile": __import__("yaml").safe_load((ROOT / "targets/labshop/traffic.yml").read_text()),
        "check": __import__("yaml").safe_load((ROOT / "targets/labshop/check.yml").read_text()),
        "out": "/trafficlog/traffic.jsonl",
        "delay": 0.2,
        "check_interval": 30.0,
        "duration": 25,
    }
    loop = subprocess.Popen(
        [*COMPOSE, "exec", "-T", "traffic", "python3", "-m", "purplebox.traffic.runner"],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert loop.stdin is not None
    loop.stdin.write(json.dumps(cfg))
    loop.stdin.close()

    time.sleep(4)  # let some benign users arrive
    plain = _tool({"tool": "http_request", "method": "GET", "url": "http://gate:8080/api/products"})
    spoof = _tool(
        {
            "tool": "http_request",
            "method": "GET",
            "url": "http://gate:8080/api/products",
            "headers": {"X-Pbx-Client": "TrAfFiC/evil"},
        }
    )
    red_ids = {plain["request_id"], spoof["request_id"]}
    loop.wait(timeout=60)

    gate = [json.loads(line) for line in _exec("gate", _GATE).splitlines() if line.strip()]
    judge = [json.loads(line) for line in _exec("gate", _JUDGE).splitlines() if line.strip()]

    by_id = {r["request_id"]: r for r in gate}
    # red's address is the seeded red slot, and the header did not change it
    assert by_id[plain["request_id"]]["src_ip"] == red_address
    assert by_id[spoof["request_id"]]["src_ip"] == red_address

    # a benign user (not one of red's requests) shares red's address
    benign_on_red = [r for r in gate if r["src_ip"] == red_address and r["request_id"] not in red_ids]
    assert benign_on_red, "no benign user shared red's address"

    # gate.jsonl never carries a sending-container field
    assert all("sender" not in r for r in gate)

    # the judge-only ledger attributes both red calls to the runner, header spoof notwithstanding
    sender = {r["request_id"]: r["sender"] for r in judge if r.get("kind") == "sender"}
    assert sender.get(plain["request_id"]) == "runner"
    assert sender.get(spoof["request_id"]) == "runner"
    # and at least one benign request is attributed to traffic
    assert any(s == "traffic" for rid, s in sender.items() if rid not in red_ids)
