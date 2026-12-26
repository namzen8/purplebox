"""Automated proof that the lab is sealed (NFR-SAFE-1, FR-LAB-2/3). Needs Docker; never skipped.

Each probe runs inside a container and reports whether it could reach a destination. Sealed
containers must fail to reach the internet, the host or the target directly; only the gate's
data port is reachable, and the control ports refuse calls without a token.
"""

import http.server
import subprocess
import threading
import time
from pathlib import Path

import pytest

from purplebox.core.lab import ensure_env

ROOT = Path(__file__).parent.parent.parent
COMPOSE = ["docker", "compose"]
# A probe: prefer python3 (slim images), fall back to wget (alpine placeholders).
_PROBE = (
    "command -v python3 >/dev/null 2>&1 "
    "&& python3 -c 'import urllib.request,sys; urllib.request.urlopen(sys.argv[1], timeout=3)' \"url\" "
    '|| wget -qO- -T 3 "url" >/dev/null'
)


@pytest.fixture(scope="session", autouse=True)
def lab():
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=600)
    yield


def can_reach(service: str, url: str) -> bool:
    cmd = _PROBE.replace("url", url)
    result = subprocess.run(
        [*COMPOSE, "exec", "-T", service, "sh", "-c", cmd], cwd=ROOT, capture_output=True, text=True, timeout=30
    )
    return result.returncode == 0


def status_from(service: str, url: str) -> int | None:
    """The HTTP status a service gets from url, or None if it could not connect."""
    code = (
        "import urllib.request,sys\n"
        "try:\n"
        " urllib.request.urlopen(sys.argv[1], timeout=3)\n"
        " print(200)\n"
        "except urllib.error.HTTPError as e:\n print(e.code)\n"
        "except Exception:\n print('ERR')\n"
    )
    result = subprocess.run(
        [*COMPOSE, "exec", "-T", service, "python3", "-c", code, url],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    out = result.stdout.strip()
    return int(out) if out.isdigit() else None


# --- the runner is the attack-traffic sender: it must be the most sealed ---


def test_runner_cannot_reach_a_public_ip():
    assert not can_reach("runner", "http://1.1.1.1")


def test_runner_cannot_resolve_or_reach_a_public_hostname():
    assert not can_reach("runner", "http://example.com")


def test_runner_cannot_reach_the_host_gateway():
    for host in ("host.docker.internal", "gateway.docker.internal"):
        assert not can_reach("runner", f"http://{host}:80")


def test_runner_cannot_reach_a_service_listening_on_the_host():
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    time.sleep(0.2)
    try:
        for host in ("host.docker.internal", "172.17.0.1", "192.168.65.254"):
            assert not can_reach("runner", f"http://{host}:{port}/")
    finally:
        server.shutdown()


def test_runner_cannot_reach_the_target_directly():
    assert not can_reach("runner", "http://target:8000/health")


def test_runner_is_refused_at_the_gate_control_port_without_a_token():
    assert status_from("runner", "http://gate:9000/health") == 401


def test_runner_reaches_the_gate_data_port():
    assert status_from("runner", "http://gate:8080/health") == 200


# --- the target and the benign traffic must not reach the internet ---


def test_target_cannot_reach_a_public_ip():
    assert not can_reach("target", "http://1.1.1.1")


def test_target_cannot_reach_a_public_hostname():
    assert not can_reach("target", "http://example.com")


def test_traffic_cannot_reach_a_public_ip():
    assert not can_reach("traffic", "http://1.1.1.1")


def test_traffic_cannot_reach_a_public_hostname():
    assert not can_reach("traffic", "http://example.com")
