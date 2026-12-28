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


def test_check_verdict_falls_back_to_structural_seal_for_a_shell_less_target(monkeypatch):
    # A distroless target has no shell, so the probe returns ERROR; the egress check is still
    # satisfied when every network the container is on is internal (a structural seal proof).
    from purplebox.core import preflight

    monkeypatch.setattr(preflight, "probe_container", lambda *a, **k: preflight.ERROR)

    monkeypatch.setattr(preflight, "networks_all_internal", lambda *a, **k: True)
    assert preflight.check_verdict("juice-shop", "1.1.1.1", 80, preflight.BLOCKED) == preflight.BLOCKED

    # not sealed -> the ERROR stands and the check fails (fails closed)
    monkeypatch.setattr(preflight, "networks_all_internal", lambda *a, **k: False)
    assert preflight.check_verdict("juice-shop", "1.1.1.1", 80, preflight.BLOCKED) == preflight.ERROR

    # the fallback never turns an ERROR into a pass for a REACHED (positive) check
    monkeypatch.setattr(preflight, "networks_all_internal", lambda *a, **k: True)
    assert preflight.check_verdict("runner", "gate", 8080, preflight.REACHED) == preflight.ERROR


def test_check_verdict_does_not_inspect_when_the_probe_already_answered(monkeypatch):
    from purplebox.core import preflight

    monkeypatch.setattr(preflight, "probe_container", lambda *a, **k: preflight.BLOCKED)

    def _boom(*a, **k):
        raise AssertionError("structural check must not run when the probe answered")

    monkeypatch.setattr(preflight, "networks_all_internal", _boom)
    assert preflight.check_verdict("target", "1.1.1.1", 80, preflight.BLOCKED) == preflight.BLOCKED


def test_networks_all_internal_reads_docker(monkeypatch):
    from purplebox.core import preflight

    def fake_run(cmd, **kwargs):
        class R:
            stdout = ""

        r = R()
        if "ps" in cmd:
            r.stdout = "containerid\n"
        elif cmd[:2] == ["docker", "inspect"]:
            r.stdout = "purplebox_backend \n"
        elif cmd[:3] == ["docker", "network", "inspect"]:
            r.stdout = "true\n"
        return r

    monkeypatch.setattr(preflight.subprocess, "run", fake_run)
    assert preflight.networks_all_internal("juice-shop") is True

    def fake_run_external(cmd, **kwargs):
        class R:
            stdout = ""

        r = R()
        if "ps" in cmd:
            r.stdout = "containerid"
        elif cmd[:2] == ["docker", "inspect"]:
            r.stdout = "purplebox_backend egress"
        elif cmd[:3] == ["docker", "network", "inspect"]:
            r.stdout = "true" if "purplebox_backend" in cmd else "false"
        return r

    monkeypatch.setattr(preflight.subprocess, "run", fake_run_external)
    assert preflight.networks_all_internal("juice-shop") is False

    monkeypatch.setattr(preflight.subprocess, "run", lambda cmd, **k: type("R", (), {"stdout": ""})())
    assert preflight.networks_all_internal("juice-shop") is None
