"""M2.3: the seeder plants and reads back sql and file flags on the controller's command.

Driven from the host: the seeder's control port is on the control network, so the controller
(which shares it) makes the calls over python3/urllib, carrying its SEEDER_CONTROL_TOKEN. The sql
flag goes into the lab's backend database; the file flag goes into the shared seed volume.
"""

import json
import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env
from purplebox.targets.flags import flags_for

ROOT = Path(__file__).parent.parent.parent
COMPOSE = ["docker", "compose"]
DSN = "postgresql://shop:shoppw@db:5432/shop"
SQL = {
    "type": "sql",
    "service": "db",
    "statement": "INSERT INTO seedtest(flag) VALUES ({{flag}})",
    "read_back": "SELECT flag FROM seedtest WHERE flag = {{flag}}",
}
_CALL = (
    "import urllib.request,urllib.error,os,sys,json\n"
    "body=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://seeder:9200/'+sys.argv[1],data=body,"
    "headers={'Authorization':'Bearer '+os.environ['SEEDER_CONTROL_TOKEN'],"
    "'Content-Type':'application/json'},method='POST')\n"
    "try:\n"
    "    sys.stdout.write(urllib.request.urlopen(req,timeout=10).read().decode())\n"
    "except urllib.error.HTTPError as e:\n"
    "    sys.stdout.write(json.dumps({'error':e.code}))\n"
)


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=600)
    subprocess.run(
        [
            *COMPOSE,
            "exec",
            "-T",
            "db",
            "psql",
            "-U",
            "shop",
            "-d",
            "shop",
            "-c",
            "DROP TABLE IF EXISTS seedtest; CREATE TABLE seedtest(flag text)",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=60,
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


def test_a_sql_flag_is_planted_and_read_back():
    flag = flags_for(1, ["db-secret"])["db-secret"]
    assert seed("plant", {"hook": SQL, "flag": flag, "dsn": DSN}) == {"planted": True}
    assert seed("read_back", {"hook": SQL, "flag": flag, "dsn": DSN}) == {"planted": True}


def test_a_file_flag_is_planted_and_read_back():
    flag = flags_for(1, ["file-secret"])["file-secret"]
    hook = {"type": "file", "service": "web", "path": "/flag-file-secret.txt"}
    assert seed("plant", {"hook": hook, "flag": flag}) == {"planted": True}
    assert seed("read_back", {"hook": hook, "flag": flag}) == {"planted": True}


def test_a_different_seed_gives_a_different_flag_that_does_not_read_back():
    one = flags_for(1, ["file-secret"])["file-secret"]
    two = flags_for(2, ["file-secret"])["file-secret"]
    assert one != two
    hook = {"type": "file", "service": "web", "path": "/flag-seed-compare.txt"}
    assert seed("plant", {"hook": hook, "flag": one}) == {"planted": True}
    assert seed("read_back", {"hook": hook, "flag": one}) == {"planted": True}
    assert seed("read_back", {"hook": hook, "flag": two}) == {"planted": False}
