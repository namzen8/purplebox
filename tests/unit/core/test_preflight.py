"""M1.9: the preflight probe classifies connects correctly and its data is well formed (no Docker)."""

import http.server
import subprocess
import sys
import threading

from purplebox.core.preflight import (
    BLOCKED,
    FORBIDDEN_CHECKS,
    PROBE_SOURCE,
    REACHED,
    classify_connect,
    probe_targets,
    self_probe,
)


def _listening_port() -> tuple[http.server.ThreadingHTTPServer, int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def test_a_listening_port_is_reached():
    server, port = _listening_port()
    try:
        assert classify_connect("127.0.0.1", port) == REACHED
    finally:
        server.shutdown()
        server.server_close()


def test_a_refused_connection_counts_as_reached():
    # nothing listens, so the kernel answers with a reset: the host is there, so this is "reached"
    assert classify_connect("127.0.0.1", 1) == REACHED


def test_a_name_that_does_not_resolve_is_blocked():
    assert classify_connect("nothing.invalid", 80) == BLOCKED


def _probe_source(host: str, port: int) -> str:
    done = subprocess.run(
        [sys.executable, "-c", PROBE_SOURCE, host, str(port)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return done.stdout.strip()


def test_the_container_probe_source_agrees_with_classify_connect():
    server, port = _listening_port()
    try:
        assert _probe_source("127.0.0.1", port) == REACHED == classify_connect("127.0.0.1", port)
    finally:
        server.shutdown()
        server.server_close()
    assert _probe_source("127.0.0.1", 1) == REACHED == classify_connect("127.0.0.1", 1)
    assert _probe_source("nothing.invalid", 80) == BLOCKED == classify_connect("nothing.invalid", 80)


def test_probe_targets_are_per_service():
    runner_targets = probe_targets("runner")
    assert runner_targets
    assert all(chk.service == "runner" and chk.expect == BLOCKED for chk in runner_targets)
    assert probe_targets("no-such-service") == []


def test_self_probe_covers_every_forbidden_destination_for_the_service():
    expected = {chk.description for chk in FORBIDDEN_CHECKS if chk.service == "runner"}
    report = self_probe("runner")
    assert set(report) == expected
    assert all(verdict in (REACHED, BLOCKED) for verdict in report.values())
