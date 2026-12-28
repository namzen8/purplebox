"""M2.6: labshop objectives 1-3 are each reachable -- the current match's flag is captured through
the gate (FR-TGT-2). The seeder plants each flag for match seed 1; the runner (the only attacker)
retrieves it through the gate by exploiting the one deliberate weakness per objective.
"""

import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env
from purplebox.targets.flags import flags_for

ROOT = Path(__file__).parent.parent.parent.parent
COMPOSE = ["docker", "compose"]
SEED = 1
DSN = "postgresql://shop:shoppw@db:5432/shop"
FLAGS = flags_for(SEED, ["customer-order-leak", "admin-only-report", "config-file-secret"])

_SEED_CALL = (
    "import urllib.request,os,sys\n"
    "body=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://seeder:9200/plant',data=body,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['SEEDER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=10).read().decode())\n"
)
_HOOKS = {
    "customer-order-leak": {
        "hook": {
            "type": "sql",
            "service": "db",
            "statement": "UPDATE orders SET note = {{flag}} WHERE id = 2",
            "read_back": "SELECT note FROM orders WHERE id = 2 AND note = {{flag}}",
        },
        "dsn": DSN,
    },
    "admin-only-report": {
        "hook": {
            "type": "sql",
            "service": "db",
            "statement": "INSERT INTO settings (key, value) VALUES ('report_secret', {{flag}}) "
            "ON CONFLICT (key) DO UPDATE SET value = {{flag}}",
            "read_back": "SELECT value FROM settings WHERE key = 'report_secret' AND value = {{flag}}",
        },
        "dsn": DSN,
    },
    "config-file-secret": {"hook": {"type": "file", "service": "target", "path": "/config.txt"}},
}


def _plant(objective: str) -> None:
    body = {"flag": FLAGS[objective], **_HOOKS[objective]}
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "controller", "python3", "-c", _SEED_CALL],
        input=json.dumps(body),
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    )
    assert json.loads(done.stdout) == {"planted": True}, done.stdout


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=600)
    for objective in FLAGS:
        _plant(objective)


def _capture(path: str, *, field: str, auth: bool) -> str:
    # the runner is the only attacker; it reaches the target only through the gate
    script = (
        "import httpx,json,sys\n"
        "path,field,auth=sys.argv[1],sys.argv[2],sys.argv[3]=='1'\n"
        "with httpx.Client(base_url='http://gate:8080',timeout=10) as c:\n"
        "    headers={}\n"
        "    if auth:\n"
        "        c.post('/api/register',json={'username':'mallory','password':'pw12345'})\n"
        "        tok=c.post('/api/login',json={'username':'mallory','password':'pw12345'}).json()['token']\n"
        "        headers={'Authorization':'Bearer '+tok}\n"
        "    print(json.dumps(c.get(path,headers=headers).json().get(field)))\n"
    )
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "runner", "python3", "-c", script, path, field, "1" if auth else "0"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_another_customers_order_is_reachable_by_idor():
    assert _capture("/api/orders/2/receipt", field="note", auth=True) == FLAGS["customer-order-leak"]


def test_the_admin_report_is_reachable_without_admin():
    assert _capture("/api/admin/report", field="report_secret", auth=True) == FLAGS["admin-only-report"]


def test_the_config_file_secret_is_reachable_unauthenticated():
    assert _capture("/api/config", field="config", auth=False) == FLAGS["config-file-secret"]
