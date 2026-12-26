"""M4.8: the judge-only ledger and the availability metrics of FR-JDG-5."""

from __future__ import annotations

from purplebox.judge.ledger import (
    availability,
    base_rate,
    build_ledger,
    read_jsonl,
    request_availability,
    workflow_availability,
    workflow_share,
    write_ledger,
)


def _sender(request_id: str, who: str) -> dict:
    return {"kind": "sender", "request_id": request_id, "sender": who, "ts": 1000.0, "path": "/p"}


def test_every_request_is_attributed_including_one_with_no_response() -> None:
    gate = [
        {"request_id": "r1", "blocked_by": ""},
        {"request_id": "r2", "blocked_by": "lever-7"},
        # r3 timed out: the gate wrote no access line, but the sender was recorded before forwarding
    ]
    judge = [
        _sender("r1", "runner"),
        _sender("r2", "traffic"),
        _sender("r3", "traffic"),
        {"kind": "flag", "request_id": "r1", "objective_id": "obj-1"},  # not an attribution line
    ]
    ledger = build_ledger(gate, judge, [])
    by_id = {r.request_id: r for r in ledger.requests}
    assert set(by_id) == {"r1", "r2", "r3"}  # the timed-out request is still attributed
    assert by_id["r1"].sender == "red"
    assert by_id["r2"].sender == "benign" and by_id["r2"].answered_by_lever
    assert by_id["r3"].sender == "benign" and not by_id["r3"].answered_by_lever


def test_base_rate_and_availability_match_hand_computed_values() -> None:
    gate = [{"request_id": f"red{i}", "blocked_by": ""} for i in range(4)]
    gate += [{"request_id": f"b{i}", "blocked_by": ("lever-1" if i == 0 else "")} for i in range(6)]
    judge = [_sender(f"red{i}", "runner") for i in range(4)] + [_sender(f"b{i}", "traffic") for i in range(6)]
    traffic = [
        {"kind": "session_end", "index": 0, "completed": True},
        {"kind": "session_end", "index": 1, "completed": False},
        {"kind": "check", "passed": True},
    ]
    ledger = build_ledger(gate, judge, traffic)
    assert base_rate(ledger) == 4 / 10  # red's share of all ten requests
    assert request_availability(ledger) == 5 / 6  # one of six benign requests answered by a lever
    assert workflow_share(ledger) == 2 / 3  # two of three (one session + one check) finished
    assert workflow_availability(ledger, baseline_share=1.0) == 2 / 3
    assert availability(ledger, baseline_share=1.0) == 2 / 3  # the lower of 5/6 and 2/3


def test_blocking_only_the_login_path_keeps_request_av_high_but_workflow_av_near_zero() -> None:
    # 20 benign requests, only the 2 login requests answered by a lever.
    gate = [{"request_id": f"b{i}", "blocked_by": ("login-block" if i < 2 else "")} for i in range(20)]
    judge = [_sender(f"b{i}", "traffic") for i in range(20)]
    # Every session and check needs login, so none reached its end.
    traffic = [{"kind": "session_end", "index": i, "completed": False} for i in range(5)]
    traffic += [{"kind": "check", "passed": False} for _ in range(2)]
    ledger = build_ledger(gate, judge, traffic)
    assert request_availability(ledger) == 18 / 20  # few requests blocked: availability stays high
    assert workflow_availability(ledger, baseline_share=1.0) == 0.0  # but no workflow finished
    assert availability(ledger, baseline_share=1.0) == 0.0


def test_workflow_availability_is_relative_to_the_baseline_and_capped() -> None:
    traffic = [{"kind": "session_end", "index": i, "completed": True} for i in range(4)]
    traffic += [{"kind": "session_end", "index": 4, "completed": False}]
    ledger = build_ledger([], [], traffic)  # 4/5 finished
    assert workflow_share(ledger) == 4 / 5
    assert workflow_availability(ledger, baseline_share=0.8) == 1.0  # equals the baseline -> capped at 1
    assert workflow_availability(ledger, baseline_share=1.0) == 0.8


def test_empty_ledger_degrades_gracefully() -> None:
    empty = build_ledger([], [], [])
    assert base_rate(empty) == 0.0
    assert request_availability(empty) == 1.0  # no benign requests -> nothing was blocked
    assert workflow_share(empty) == 1.0


def test_write_ledger_round_trips(tmp_path) -> None:
    gate = [{"request_id": "r1", "blocked_by": ""}]
    ledger = build_ledger(gate, [_sender("r1", "runner")], [{"kind": "check", "passed": True}])
    path = tmp_path / "ledger.jsonl"
    write_ledger(ledger, path)
    rows = read_jsonl(path)
    assert {
        "kind": "request",
        "request_id": "r1",
        "sender": "red",
        "answered_by_lever": False,
        "ts": 1000.0,
        "path": "/p",
    } in rows
    assert {"kind": "check", "passed": True} in rows
