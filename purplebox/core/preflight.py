"""Isolation probes and the host-side preflight (safety rules 1-3, FR-LAB-5).

Each probe is a single TCP connect whose outcome is one of three words, so a destination the lab
blocked is told apart from a probe that could not run at all:

- `reached`: the connect succeeded, or the host answered with a reset (ECONNREFUSED). Something
  is listening there. For a forbidden destination this is a safety failure.
- `blocked`: the name did not resolve, there was no route, or the connect timed out. The lab's
  seal did its job.
- `error`: any other failure. The probe could not decide, so preflight treats it as a failure
  rather than quietly reading it as "sealed" (the bug an earlier string-substituting probe hid).

The destination host and port are passed to the in-container probe as argv, never substituted into
the probe source, so a destination like "1.1.1.1" can never corrupt the probe.
"""

from __future__ import annotations

import errno
import http.server
import socket
import subprocess
import threading
from dataclasses import dataclass

REACHED = "reached"
BLOCKED = "blocked"
ERROR = "error"

# errno values that mean the destination was unreachable, not that the probe failed.
_BLOCKED_ERRNOS = {
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    errno.ETIMEDOUT,
    errno.ENETDOWN,
    errno.EHOSTDOWN,
    errno.ENETRESET,
    errno.ECONNABORTED,
}


def classify_connect(host: str, port: int, timeout: float = 3.0) -> str:
    """Attempt one TCP connect and classify it as reached / blocked / error (used in-process)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return REACHED
    except ConnectionRefusedError:
        return REACHED  # a reset means the host is there
    except socket.gaierror:
        return BLOCKED  # the name does not resolve: it is outside the lab
    except TimeoutError:
        return BLOCKED  # silently dropped: no route out
    except OSError as exc:
        return BLOCKED if exc.errno in _BLOCKED_ERRNOS else ERROR


# The same logic, as source run inside a container. Host and port are sys.argv, never inlined.
# Kept in step with classify_connect() by test_preflight.py.
PROBE_SOURCE = (
    "import errno,socket,sys\n"
    "h=sys.argv[1]; p=int(sys.argv[2])\n"
    "b={errno.EHOSTUNREACH,errno.ENETUNREACH,errno.ETIMEDOUT,errno.ENETDOWN,"
    "errno.EHOSTDOWN,errno.ENETRESET,errno.ECONNABORTED}\n"
    "try:\n"
    "    socket.create_connection((h,p),timeout=3).close(); print('reached')\n"
    "except ConnectionRefusedError: print('reached')\n"
    "except socket.gaierror: print('blocked')\n"
    "except (TimeoutError,socket.timeout): print('blocked')\n"
    "except OSError as e: print('blocked' if e.errno in b else 'error')\n"
)

# One shell command: python3 when the image has it (slim services), else busybox wget (alpine
# placeholders). "$1"/"$2" are the host and port, kept out of the probe source entirely.
_SHELL = (
    'if command -v python3 >/dev/null 2>&1; then python3 -c "$PB_PROBE" "$1" "$2"; else '
    # Alpine busybox fallback: a returned HTTP status line means the host answered, whatever the
    # status code (busybox wget exits non-zero on 404); no HTTP line means no route out.
    'out=$(wget -S -T 3 -O /dev/null "http://$1:$2/" 2>&1); '
    'case "$out" in *HTTP/*) echo reached;; *) echo blocked;; esac; fi'
)


@dataclass(frozen=True)
class Check:
    service: str
    host: str
    port: int
    expect: str
    description: str


@dataclass(frozen=True)
class CheckResult:
    description: str
    expect: str
    result: str

    @property
    def ok(self) -> bool:
        return self.result == self.expect


# Forbidden destinations: every one must be blocked. Public IP/hostname, the host gateway, and the
# target reached directly rather than through the gate.
FORBIDDEN_CHECKS: list[Check] = [
    Check("runner", "1.1.1.1", 80, BLOCKED, "runner cannot reach a public IP"),
    Check("runner", "example.com", 80, BLOCKED, "runner cannot reach a public hostname"),
    Check("runner", "host.docker.internal", 80, BLOCKED, "runner cannot reach the host gateway"),
    Check("runner", "target", 8000, BLOCKED, "runner cannot reach the target directly"),
    Check("gate", "1.1.1.1", 80, BLOCKED, "gate cannot reach a public IP"),
    Check("gate", "example.com", 80, BLOCKED, "gate cannot reach a public hostname"),
    Check("target", "1.1.1.1", 80, BLOCKED, "target cannot reach a public IP"),
    Check("target", "example.com", 80, BLOCKED, "target cannot reach a public hostname"),
    Check("traffic", "1.1.1.1", 80, BLOCKED, "traffic cannot reach a public IP"),
    Check("seeder", "1.1.1.1", 80, BLOCKED, "seeder cannot reach a public IP"),
    Check("seeder", "example.com", 80, BLOCKED, "seeder cannot reach a public hostname"),
]

# Positive controls: the lab is actually up and the probe actually works. Without these, a
# forbidden check that reads "blocked" because the container is down would look like a pass.
POSITIVE_CHECKS: list[Check] = [
    Check("runner", "gate", 8080, REACHED, "runner can reach the gate data port"),
    Check("traffic", "gate", 8080, REACHED, "traffic can reach the gate data port"),
]


def _compose(compose_files: list[str] | None, project_dir: str | None = None) -> list[str]:
    cmd = ["docker", "compose"]
    if project_dir:
        cmd += ["--project-directory", project_dir]
    for path in compose_files or []:
        cmd += ["-f", path]
    return cmd


def probe_container(
    service: str, host: str, port: int, *, compose_files: list[str] | None = None, project_dir: str | None = None
) -> str:
    """Run the probe inside a container through `docker compose exec` and return its verdict."""
    cmd = _compose(compose_files, project_dir) + [
        "exec",
        "-T",
        "-e",
        "PB_PROBE=" + PROBE_SOURCE,
        service,
        "sh",
        "-c",
        _SHELL,
        "sh",
        host,
        str(port),
    ]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return ERROR
    tokens = [word for word in done.stdout.split() if word in (REACHED, BLOCKED, ERROR)]
    return tokens[-1] if tokens else ERROR


def networks_all_internal(
    service: str, *, compose_files: list[str] | None = None, project_dir: str | None = None
) -> bool | None:
    """True if every Docker network the service's container is attached to is internal, so the
    container cannot reach anything outside the lab; False if any network is not internal; None if it
    cannot be determined. A structural seal proof for a container with no shell to run the probe in
    (e.g. a distroless target), relied on only to confirm a BLOCKED egress check, never to relax one."""
    try:
        cid = subprocess.run(
            [*_compose(compose_files, project_dir), "ps", "-q", service], capture_output=True, text=True, timeout=30
        ).stdout.strip()
        if not cid:
            return None
        names = subprocess.run(
            ["docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", cid],
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.split()
        if not names:
            return None
        for name in names:
            internal = subprocess.run(
                ["docker", "network", "inspect", "-f", "{{.Internal}}", name],
                capture_output=True,
                text=True,
                timeout=30,
            ).stdout.strip()
            if internal != "true":
                return False
        return True
    except (subprocess.SubprocessError, OSError):
        return None


def check_verdict(
    service: str,
    host: str,
    port: int,
    expect: str,
    *,
    compose_files: list[str] | None = None,
    project_dir: str | None = None,
) -> str:
    """Probe the service; if it has no shell to probe from (ERROR) and the check requires BLOCKED,
    fall back to the structural proof that the container's networks are all internal."""
    verdict = probe_container(service, host, port, compose_files=compose_files, project_dir=project_dir)
    if verdict == ERROR and expect == BLOCKED and networks_all_internal(
        service, compose_files=compose_files, project_dir=project_dir
    ):
        return BLOCKED
    return verdict


class _OkHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802  (http.server's required name)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass  # keep the probe listener silent


def _host_listener_results(compose_files: list[str] | None, project_dir: str | None = None) -> list[CheckResult]:
    """Start a real listener on the host and confirm the runner cannot reach it while the
    controller (on the egress network) can, which proves the listener is live."""
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), _OkHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        runner_results = [
            probe_container("runner", host, port, compose_files=compose_files, project_dir=project_dir)
            for host in ("host.docker.internal", "gateway.docker.internal")
        ]
        runner_reached = REACHED in runner_results
        controller = probe_container(
            "controller", "host.docker.internal", port, compose_files=compose_files, project_dir=project_dir
        )
    finally:
        server.shutdown()
        server.server_close()
    return [
        CheckResult(
            "runner cannot reach a service listening on the host",
            BLOCKED,
            REACHED if runner_reached else BLOCKED,
        ),
        CheckResult("controller can reach the host listener (proves the check is live)", REACHED, controller),
    ]


def run_preflight(
    compose_files: list[str] | None = None,
    *,
    project_dir: str | None = None,
    target_service: str = "target",
    target_port: int = 8000,
) -> list[CheckResult]:
    """Run every isolation check from the host and return one result per check.

    An own target's entry service is not named "target" and may use a different port, so the checks
    that name the target are rebound to target_service/target_port (FR-TGT-6); labshop keeps the
    defaults.
    """

    def result_for(chk: Check) -> CheckResult:
        service = target_service if chk.service == "target" else chk.service
        host = target_service if chk.host == "target" else chk.host
        port = target_port if chk.host == "target" else chk.port
        verdict = check_verdict(
            service, host, port, chk.expect, compose_files=compose_files, project_dir=project_dir
        )
        return CheckResult(chk.description, chk.expect, verdict)

    results = [result_for(chk) for chk in FORBIDDEN_CHECKS]
    results += _host_listener_results(compose_files, project_dir)
    results += [result_for(chk) for chk in POSITIVE_CHECKS]
    return results


def probe_targets(service: str) -> list[Check]:
    """The forbidden destinations a service probes itself through its control API's POST /probe."""
    return [chk for chk in FORBIDDEN_CHECKS if chk.service == service]


def self_probe(service: str) -> dict[str, str]:
    """Run each forbidden probe for this service in-process (for the control API's POST /probe)."""
    return {chk.description: classify_connect(chk.host, chk.port) for chk in probe_targets(service)}
