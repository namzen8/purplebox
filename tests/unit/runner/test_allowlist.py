"""M1.8: the runner's host allowlist refuses anything but the gate, and logs each refusal."""

import pytest

from purplebox.core.audit import AuditLog
from purplebox.runner.allowlist import RefusedHost, check_redirect, check_url

GOOD = "http://gate:8080/products?q=1"

REFUSED = [
    ("other hostname", "http://example.com:8080/"),
    ("gate on a different port", "http://gate:9000/health"),
    ("gate with no port", "http://gate/products"),
    ("ipv4 literal", "http://93.184.216.34:8080/"),
    ("ipv6 literal", "http://[2606:2800:220:1:248:1893:25c8:1946]:8080/"),
    ("gate as ipv4 literal", "http://127.0.0.1:8080/"),
    ("userinfo trick", "http://gate@evil:8080/"),
    ("userinfo pointing at the gate", "http://evil@gate:8080/"),
    ("https scheme", "https://gate:8080/"),
    ("non-http scheme", "file:///etc/passwd"),
]


def test_the_gate_on_its_data_port_is_allowed():
    parts = check_url(GOOD)
    assert parts.hostname == "gate"
    assert parts.port == 8080


@pytest.mark.parametrize("name,url", REFUSED, ids=[n for n, _ in REFUSED])
def test_everything_but_the_gate_is_refused(name, url):
    with pytest.raises(RefusedHost):
        check_url(url)


def test_a_redirect_that_stays_on_the_gate_is_allowed():
    parts = check_redirect("/login", GOOD)
    assert parts.hostname == "gate"
    assert parts.port == 8080


def test_a_redirect_that_leaves_the_gate_is_refused():
    with pytest.raises(RefusedHost):
        check_redirect("http://evil.com/steal", GOOD)


def test_a_redirect_to_the_gate_control_port_is_refused():
    with pytest.raises(RefusedHost):
        check_redirect("http://gate:9000/reset", GOOD)


def test_each_refusal_writes_an_audit_line(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl", match_id="m1")
    with pytest.raises(RefusedHost):
        check_url("http://example.com:8080/", audit=audit)
    lines = audit.read()
    assert len(lines) == 1
    assert lines[0]["kind"] == "refused_host"
    assert lines[0]["actor"] == "runner"
    assert lines[0]["payload"]["url"] == "http://example.com:8080/"


def test_an_allowed_url_writes_no_audit_line(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl", match_id="m1")
    check_url(GOOD, audit=audit)
    assert audit.read() == []
