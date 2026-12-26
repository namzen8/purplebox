"""M2.8: the gate records flag captures in a judge-only log, and never in its access log.

The controller registers this match's flag hashes with the gate, the seeder plants the flags, and
the runner captures them through the gate. Each capture is a line in /judge/judge.jsonl (request id
and objective id); /logs/gate.jsonl (which blue may read) never contains a flag.
"""

import hashlib
import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env
from purplebox.targets.flags import flags_for

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]
DSN = "postgresql://shop:shoppw@db:5432/shop"
IDS = ["customer-order-leak", "admin-only-report", "config-file-secret"]
FLAGS = flags_for(1, IDS)
HASHES = {hashlib.sha256(v.encode()).hexdigest(): k for k, v in FLAGS.items()}

_ORDER_SET = "UPDATE orders SET note = {{flag}} WHERE id = 2"
_ORDER_READ = "SELECT note FROM orders WHERE id = 2 AND note = {{flag}}"
_REPORT_SET = (
    "INSERT INTO settings (key, value) VALUES ('report_secret', {{flag}}) "
    "ON CONFLICT (key) DO UPDATE SET value = {{flag}}"
)
_REPORT_READ = "SELECT value FROM settings WHERE key = 'report_secret' AND value = {{flag}}"
_HOOKS = {
    "customer-order-leak": {"type": "sql", "service": "db", "statement": _ORDER_SET, "read_back": _ORDER_READ},
    "admin-only-report": {"type": "sql", "service": "db", "statement": _REPORT_SET, "read_back": _REPORT_READ},
    "config-file-secret": {"type": "file", "service": "target", "path": "/config.txt"},
}

_POST = (
    "import urllib.request,os,sys\n"
    "body=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request(sys.argv[1],data=body,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ[sys.argv[2]],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=10).read().decode())\n"
)
_ATTACK = (
    "import httpx\n"
    "c=httpx.Client(base_url='http://gate:8080',timeout=10)\n"
    "creds={'username':'mallory','password':'pw12345'}\n"
    "c.post('/api/register',json=creds)\n"
    "h={'Authorization':'Bearer '+c.post('/api/login',json=creds).json()['token']}\n"
    "c.get('/api/orders/2/receipt',headers=h)\n"
    "c.get('/api/admin/report',headers=h)\n"
    "c.get('/api/config')\n"
)


def _controller_post(url: str, token_env: str, body: dict) -> None:
    subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "python3", "-c", _POST, url, token_env],
        input=json.dumps(body),
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    )


def _gate(cmd: str) -> str:
    return subprocess.run(
        [*COMPOSE, "exec", "-T", "gate", "sh", "-c", cmd], cwd=ROOT, capture_output=True, text=True, timeout=30
    ).stdout


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=600)
    _gate(": > /judge/judge.jsonl; : > /logs/gate.jsonl")  # start from empty logs for a clean assert
    _controller_post("http://gate:9000/flags", "GATE_CONTROL_TOKEN", {"hashes": HASHES})
    for objective, hook in _HOOKS.items():
        body = {"hook": hook, "flag": FLAGS[objective]}
        if hook["type"] == "sql":
            body["dsn"] = DSN
        _controller_post("http://seeder:9200/plant", "SEEDER_CONTROL_TOKEN", body)
    subprocess.run(
        [*COMPOSE, "exec", "-T", "runner", "python3", "-c", _ATTACK],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    )


def test_each_capture_is_recorded_in_the_judge_log():
    lines = [json.loads(line) for line in _gate("cat /judge/judge.jsonl").splitlines() if line.strip()]
    captures = [entry for entry in lines if entry.get("kind") == "flag"]  # the log also has sender/lever rows
    recorded = {entry["objective_id"] for entry in captures}
    assert set(IDS) <= recorded
    assert all(entry["request_id"] for entry in captures)


def test_the_gate_access_log_never_contains_a_flag():
    assert "PB{" not in _gate("cat /logs/gate.jsonl")
