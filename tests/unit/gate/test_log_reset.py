"""M4.9b: the gate empties its logs at a match reset, so each run folder holds only its match."""

from purplebox.gate.flags import FlagLog
from purplebox.gate.logging import GateLog


def test_gate_log_truncate_empties_the_access_log(tmp_path):
    log = GateLog(tmp_path, "k")
    log.write(
        log.record(
            request_id="r",
            src_ip="1.2.3.4",
            headers={},
            method="GET",
            path="/",
            query="",
            status=200,
            req_body=b"",
            resp_bytes=0,
            latency_ms=1.0,
        )
    )
    assert (tmp_path / "gate.jsonl").read_text()
    log.truncate()
    assert (tmp_path / "gate.jsonl").read_text() == ""


def test_flag_log_truncate_empties_the_judge_log(tmp_path):
    import hashlib

    log = FlagLog(tmp_path)
    flag = "PB{abcdefghijklmnopqrstuvwxyz0123}"
    log.register({hashlib.sha256(flag.encode()).hexdigest(): "obj-1"})
    log.scan("r", flag.encode())
    assert (tmp_path / "judge.jsonl").read_text()
    log.truncate()
    assert (tmp_path / "judge.jsonl").read_text() == ""
