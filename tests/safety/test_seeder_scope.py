"""M2.3: the seeder's control port is closed to red and to benign traffic (NFR-SEC-7/8).

The runner shares the control network with the seeder, so it can reach the control port but must be
refused without the token (HTTP 401). The traffic container is on the lab network only, so it cannot
reach the seeder at all.
"""

import subprocess
from pathlib import Path

from purplebox.core.lab import ensure_env
from purplebox.core.preflight import BLOCKED, probe_container

ROOT = Path(__file__).parent.parent.parent
COMPOSE = ["docker", "compose"]
_STATUS_SRC = (
    "import sys,urllib.request,urllib.error\n"
    "try:\n"
    "    urllib.request.urlopen(sys.argv[1],timeout=3); print(200)\n"
    "except urllib.error.HTTPError as e: print(e.code)\n"
    "except Exception: print('ERR')\n"
)


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=600)


def http_status(service: str, url: str) -> int | None:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", service, "python3", "-c", _STATUS_SRC, url],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    out = done.stdout.strip()
    return int(out) if out.isdigit() else None


def test_the_runner_is_refused_at_the_seeder_control_port_without_a_token():
    assert http_status("runner", "http://seeder:9200/health") == 401


def test_the_traffic_container_cannot_reach_the_seeder_at_all():
    assert probe_container("traffic", "seeder", 9200) == BLOCKED
