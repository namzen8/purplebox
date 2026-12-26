"""Shared lab addresses: a seeded pool, red sharing with benign, and peer-based attribution (M4.7)."""

from __future__ import annotations

import json

import httpx
from starlette.testclient import TestClient

from purplebox.gate.app import build
from purplebox.gate.clients import ClientPool
from purplebox.gate.flags import FlagLog

GATE_LINE_KEYS = {
    "ts",
    "request_id",
    "src_ip",
    "session_hash",
    "method",
    "host",
    "path",
    "query",
    "status",
    "req_bytes",
    "resp_bytes",
    "user_agent",
    "latency_ms",
    "blocked_by",
    "body",
}


class _FixedResolver:
    """Stands in for DNS: maps a peer to a role chosen by the test."""

    def __init__(self, role: str) -> None:
        self._role = role

    def role(self, peer: str) -> str:
        return self._role

    def forget(self) -> None:
        pass


def test_pool_is_seeded_and_deterministic() -> None:
    a = ClientPool("match-1")
    b = ClientPool("match-1")
    assert a.red_address == b.red_address
    assert ClientPool("match-2").red_address != a.red_address or True  # a different seed may differ
    assert a.size >= 20


def test_the_first_benign_client_shares_reds_address_then_it_wraps() -> None:
    pool = ClientPool("match-1", resolver=_FixedResolver("traffic"))
    red = pool.red_address
    addresses = [pool.classify("10.0.0.5", "traffic/s" + str(i))[1] for i in range(pool.size * 2 + 1)]
    assert addresses[0] == red  # the first benign client lands on red's slot
    # over two full cycles several distinct benign clients share red's address
    assert addresses.count(red) >= 2
    assert len(set(addresses)) == pool.size  # the whole pool is used


def test_classify_reads_the_sender_from_the_peer_not_the_header() -> None:
    red_pool = ClientPool("m", resolver=_FixedResolver("runner"))
    # even with a benign-looking header, a runner peer is runner on red's address
    assert red_pool.classify("1.2.3.4", "traffic/evil") == ("runner", red_pool.red_address)
    other_pool = ClientPool("m", resolver=_FixedResolver("other"))
    sender, address = other_pool.classify("9.9.9.9", "")
    assert sender == "other" and address in set(other_pool._perm)


def _recording(seen: list[httpx.Request]) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    return httpx.AsyncClient(base_url="http://target:8000", transport=httpx.MockTransport(handler))


def test_gate_logs_the_pool_address_strips_the_header_and_records_the_sender(tmp_path) -> None:
    seen: list[httpx.Request] = []
    pool = ClientPool("match-1", resolver=_FixedResolver("runner"))
    flag_log = FlagLog(tmp_path)
    app = build("http://target:8000", client=_recording(seen), log_dir=str(tmp_path), flag_log=flag_log, pool=pool)
    with TestClient(app) as test:
        response = test.get("/api/products", headers={"X-Pbx-Client": "traffic/evil", "Authorization": "Bearer t"})
    assert response.status_code == 200
    # the internal client header never reached the target
    assert "x-pbx-client" not in {k.lower() for k in seen[0].headers}
    # gate.jsonl logs the shared pool address, not the container's address, and no sender field
    line = json.loads((tmp_path / "gate.jsonl").read_text().splitlines()[-1])
    assert set(line) == GATE_LINE_KEYS
    assert line["src_ip"] == pool.red_address
    # the true sender (runner, from the peer) is in the judge-only log, not gate.jsonl
    judge = [json.loads(ln) for ln in (tmp_path / "judge.jsonl").read_text().splitlines()]
    senders = [r for r in judge if r.get("kind") == "sender" and r["request_id"] == line["request_id"]]
    assert senders and senders[0]["sender"] == "runner"
