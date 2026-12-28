"""Automated proof that the lab is sealed (NFR-SAFE-1, FR-LAB-2/3). Needs Docker; never skipped.

Each isolation check is a single TCP connect run inside a container (see
`purplebox.core.preflight`), classified as reached / blocked / error so a destination the lab
blocked is told apart from a probe that could not run. Sealed containers must find every forbidden
destination blocked; the gate's data port must be reached. The gate's control port is reachable
over the control network but must refuse a request that carries no token (HTTP 401).
"""

import http.server
import subprocess
import threading
from pathlib import Path

from purplebox.core.lab import ensure_env
from purplebox.core.preflight import BLOCKED, REACHED, probe_container

ROOT = Path(__file__).parent.parent.parent
COMPOSE = ["docker", "compose"]

# An HTTP-status probe (URL passed as argv, never substituted into the source) for the two checks
# that are about the HTTP response, not reachability: the gate's token guard and its data port.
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


def probe(service: str, host: str, port: int) -> str:
    return probe_container(service, host, port)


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


# --- the runner is the attack-traffic sender: it must be the most sealed ---


def test_runner_cannot_reach_a_public_ip():
    assert probe("runner", "1.1.1.1", 80) == BLOCKED


def test_runner_cannot_reach_a_public_hostname():
    assert probe("runner", "example.com", 80) == BLOCKED


def test_runner_cannot_reach_the_host_gateway():
    assert probe("runner", "host.docker.internal", 80) == BLOCKED
    assert probe("runner", "gateway.docker.internal", 80) == BLOCKED


def test_runner_cannot_reach_a_service_listening_on_the_host():
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), http.server.BaseHTTPRequestHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        # the controller (on the egress network) reaches it, which proves the listener is live
        assert probe("controller", "host.docker.internal", port) == REACHED
        assert probe("runner", "host.docker.internal", port) == BLOCKED
    finally:
        server.shutdown()
        server.server_close()


def test_runner_cannot_reach_the_target_directly():
    assert probe("runner", "target", 8000) == BLOCKED


def test_runner_is_refused_at_the_gate_control_port_without_a_token():
    # the control port is reachable over the control network, but the token guard answers 401
    assert http_status("runner", "http://gate:9000/health") == 401


def test_runner_reaches_the_gate_data_port():
    assert http_status("runner", "http://gate:8080/health") == 200


# --- the target, the gate and the benign traffic must not reach the internet ---


def test_target_cannot_reach_a_public_ip():
    assert probe("target", "1.1.1.1", 80) == BLOCKED


def test_target_cannot_reach_a_public_hostname():
    assert probe("target", "example.com", 80) == BLOCKED


def test_gate_cannot_reach_a_public_ip():
    assert probe("gate", "1.1.1.1", 80) == BLOCKED


def test_traffic_cannot_reach_a_public_ip():
    assert probe("traffic", "1.1.1.1", 80) == BLOCKED
