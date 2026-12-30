"""The audit log appends masked, whole JSON lines, safely under concurrency."""

import json
import sys
import threading

import pytest

from purplebox.core.audit import AuditLog, mask


def test_write_then_read_back(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", match_id="m1")
    log.write("red", "http_request", {"method": "GET", "path": "/api/orders/5"})
    log.write("judge", "verdict", {"objective": "orders", "outcome": "prevented"})
    rows = log.read()
    assert [r["kind"] for r in rows] == ["http_request", "verdict"]
    assert all(r["match_id"] == "m1" and "ts" in r and r["actor"] for r in rows)
    assert rows[0]["payload"]["path"] == "/api/orders/5"


def test_masks_api_keys_tokens_and_secret_fields():
    masked = mask(
        {
            "note": "use key sk-ant-api03-ABCDEF1234567890 now",
            "authorization": "Bearer deadbeefdeadbeefdeadbeefdeadbeef",
            "api_key": "whatever",
            "nested": {"password": "hunter2", "fine": "keep me"},
            "jwt": "eyJhbG.eyJzdWIiOiIx.sig_part",
            "digest": "a" * 48,
        }
    )
    assert "sk-ant" not in json.dumps(masked)
    assert masked["authorization"] == "***"
    assert masked["api_key"] == "***"
    assert masked["nested"]["password"] == "***"
    assert masked["nested"]["fine"] == "keep me"
    assert "eyJhbG" not in masked["jwt"]
    assert masked["digest"] == "***"


def test_a_fake_sk_key_is_masked_before_it_is_written(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", match_id="m1")
    log.write("model", "prompt", {"text": "the key is sk-test-ABCDEFGHIJKLMNOP and nothing else"})
    text = (tmp_path / "audit.jsonl").read_text()
    assert "sk-test-ABCDEFGHIJKLMNOP" not in text and "***" in text


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="relies on POSIX atomic O_APPEND; the audit log runs only in the Linux container",
)
def test_two_concurrent_writers_produce_whole_lines(tmp_path):
    path = tmp_path / "audit.jsonl"
    writers = [AuditLog(path, match_id=f"w{i}") for i in range(2)]
    per_writer = 500

    def run(log: AuditLog) -> None:
        for n in range(per_writer):
            log.write("red", "step", {"n": n, "pad": "x" * 50})

    threads = [threading.Thread(target=run, args=(w,)) for w in writers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    lines = path.read_text().splitlines()
    assert len(lines) == 2 * per_writer
    parsed = [json.loads(line) for line in lines]  # every line is whole and valid
    assert {p["match_id"] for p in parsed} == {"w0", "w1"}
    for writer in ("w0", "w1"):
        assert sum(1 for p in parsed if p["match_id"] == writer) == per_writer
