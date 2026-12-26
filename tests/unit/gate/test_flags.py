"""M2.8: the gate records only registered flags that appear in a response, to the judge-only log."""

import hashlib
import json

from purplebox.gate.flags import FlagLog


def _h(flag: str) -> str:
    return hashlib.sha256(flag.encode()).hexdigest()


def test_a_registered_flag_in_a_response_is_recorded(tmp_path):
    log = FlagLog(tmp_path)
    flag = "PB{abcdefghijklmnopqrstuvwxyz0123}"
    log.register({_h(flag): "obj-1"})
    log.scan("req-1", b'{"note": "' + flag.encode() + b'"}')
    lines = [json.loads(line) for line in (tmp_path / "judge.jsonl").read_text().splitlines()]
    assert lines == [{"ts": lines[0]["ts"], "kind": "flag", "request_id": "req-1", "objective_id": "obj-1"}]


def test_an_unregistered_flag_shaped_token_is_ignored(tmp_path):
    log = FlagLog(tmp_path)
    log.register({_h("PB{aaaaaaaaaaaaaaaaaaaaaaaa}"): "obj-1"})
    log.scan("req-1", b"PB{bbbbbbbbbbbbbbbbbbbbbbbb}")  # flag-shaped but not this match's
    assert not (tmp_path / "judge.jsonl").exists() or (tmp_path / "judge.jsonl").read_text() == ""


def test_each_objective_is_recorded_once_per_request(tmp_path):
    log = FlagLog(tmp_path)
    flag = "PB{abcdefghijklmnopqrstuvwxyz0123}"
    log.register({_h(flag): "obj-1"})
    log.scan("req-1", (flag + " " + flag).encode())  # two copies in one response
    lines = (tmp_path / "judge.jsonl").read_text().splitlines()
    assert len(lines) == 1


def test_nothing_is_recorded_before_flags_are_registered(tmp_path):
    log = FlagLog(tmp_path)
    log.scan("req-1", b"PB{abcdefghijklmnopqrstuvwxyz0123}")
    assert not (tmp_path / "judge.jsonl").exists()
