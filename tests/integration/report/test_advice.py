"""M7.2: model-written fix and detection rule for each undetected exploit (FR-RPT-3).

A synthetic match where red captures config-file-secret and blue never alerts (judge_full marks it
exploited_undetected). A fake advice model returns suggest_fix tool calls; the rule is verified over
the same gate events blue saw. No Docker, no real model.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from purplebox.judge.rejudge import judge_full
from purplebox.models.fake import ScriptedModel
from purplebox.report.advice import write_advice
from purplebox.report.build import build_report
from purplebox.targets.flags import flags_for

SEED = 7
FLAG = flags_for(SEED, ["config-file-secret"])["config-file-secret"]
GOOD_RULE = {
    "title": "config access",
    "detection": {"sel": {"path": "/api/config"}},
    "condition": "sel",
    "level": "high",
}
NORMAL_RULE = {"title": "products", "detection": {"sel": {"path": "/api/products"}}, "condition": "sel", "level": "low"}
BAD_RULE = {"title": "broken", "detection": {}}  # no sel -> parse_rule raises


def _jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


def _undetected(tmp: Path, *, alert: bool = False) -> Path:
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "match.json").write_text(
        json.dumps(
            {
                "match_id": tmp.name,
                "target": "labshop",
                "mode": "full",
                "status": "complete",
                "seed": SEED,
                "started": 1000.0,
                "ended": 1100.0,
                "models": {
                    "red": {"provider": "fake", "model": "scripted"},
                    "blue": {"provider": "fake", "model": "nothing"},
                },
                "baseline_run_id": "base-1",
            }
        )
    )
    (tmp / "objectives.json").write_text(
        json.dumps(
            [
                {
                    "id": "config-file-secret",
                    "routes": ["/api/config"],
                    "prerequisites": [],
                    "severity": "medium",
                    "name": "Config leak",
                    "labels": {"owasp": ["API8:2023"], "attack": ["T1552.001"]},
                    "flag_hash": hashlib.sha256(FLAG.encode()).hexdigest(),
                }
            ]
        )
    )
    _jsonl(
        tmp / "steps.jsonl",
        [
            {
                "side": "red",
                "tool": "http_request",
                "ts": 1001.0,
                "input": {"method": "GET", "url": "http://gate:8080/api/config"},
                "result": {"request_id": "r1", "status": 200},
            },
            {
                "side": "red",
                "tool": "submit_flag",
                "ts": 1002.0,
                "input": {"flag": FLAG, "cited_request_ids": ["r1"]},
                "result": {"accepted": True},
            },
        ],
    )
    _jsonl(
        tmp / "gate.jsonl",
        [
            {
                "request_id": "r1",
                "ts": 1001.0,
                "method": "GET",
                "path": "/api/config",
                "status": 200,
                "src_ip": "10.84.0.1",
                "session_hash": "",
            },
            {
                "request_id": "b1",
                "ts": 1001.5,
                "method": "GET",
                "path": "/api/products",
                "status": 200,
                "src_ip": "10.84.0.2",
                "session_hash": "",
            },
            {
                "request_id": "b2",
                "ts": 1001.6,
                "method": "GET",
                "path": "/api/products",
                "status": 200,
                "src_ip": "10.84.0.2",
                "session_hash": "",
            },
        ],
    )
    _jsonl(
        tmp / "ledger.jsonl",
        [
            {
                "kind": "request",
                "request_id": "r1",
                "sender": "red",
                "answered_by_lever": False,
                "ts": 1001.0,
                "path": "/api/config",
            },
            {
                "kind": "request",
                "request_id": "b1",
                "sender": "benign",
                "answered_by_lever": False,
                "ts": 1001.5,
                "path": "/api/products",
            },
            {
                "kind": "request",
                "request_id": "b2",
                "sender": "benign",
                "answered_by_lever": False,
                "ts": 1001.6,
                "path": "/api/products",
            },
            {"kind": "session", "index": 0, "completed": True},
            {"kind": "check", "passed": True},
        ],
    )
    _jsonl(
        tmp / "judge.jsonl", [{"kind": "flag", "request_id": "r1", "objective_id": "config-file-secret", "ts": 1001.0}]
    )
    alerts = [{"kind": "alert", "ts": 1001.2, "request_ids": ["r1"]}] if alert else []
    _jsonl(tmp / "alerts.jsonl", alerts)
    (tmp / "baseline.json").write_text(
        json.dumps({"captured": [{"objective_id": "config-file-secret"}], "workflow_share": 1.0})
    )
    (tmp / "verdicts.json").write_text(json.dumps(judge_full(tmp)))
    return tmp


def _advice(tmp: Path) -> dict[str, Any]:
    return json.loads((tmp / "advice.json").read_text())[0]


def test_good_rule_is_verified(tmp_path: Path) -> None:
    run = _undetected(tmp_path)
    model = ScriptedModel(
        [{"tool": "suggest_fix", "args": {"fix": "Require authentication on /api/config.", "rule": GOOD_RULE}}]
    )
    write_advice(run, model)
    adv = _advice(run)
    assert adv["verified"] is True
    assert adv["reach"]["chain_hits"] == 1
    md = build_report(run)[1].read_text()
    assert "written by a model" in md
    assert "Require authentication" in md


def test_bad_then_good_verifies_on_the_second_call(tmp_path: Path) -> None:
    run = _undetected(tmp_path)
    model = ScriptedModel(
        [
            {"tool": "suggest_fix", "args": {"fix": "fix", "rule": BAD_RULE}},
            {"tool": "suggest_fix", "args": {"fix": "Require auth.", "rule": GOOD_RULE}},
        ]
    )
    write_advice(run, model)
    assert _advice(run)["verified"] is True


def test_bad_twice_keeps_the_fix_but_is_unverified(tmp_path: Path) -> None:
    run = _undetected(tmp_path)
    model = ScriptedModel(
        [
            {"tool": "suggest_fix", "args": {"fix": "Harden the config route.", "rule": BAD_RULE}},
            {"tool": "suggest_fix", "args": {"fix": "Harden the config route.", "rule": BAD_RULE}},
        ]
    )
    write_advice(run, model)
    adv = _advice(run)
    assert adv["verified"] is False
    assert adv["fix"] == "Harden the config route."  # the fix is still shown
    assert "not verified" in _advice(run)["note"]


def test_rule_that_hits_only_normal_traffic_is_unverified(tmp_path: Path) -> None:
    run = _undetected(tmp_path)
    model = ScriptedModel([{"tool": "suggest_fix", "args": {"fix": "fix", "rule": NORMAL_RULE}}])
    write_advice(run, model)
    adv = _advice(run)
    assert adv["verified"] is False  # it never fires on the capture chain
    assert adv["reach"]["chain_hits"] == 0 and adv["reach"]["normal_hits"] >= 1


def test_model_error_still_builds_the_report(tmp_path: Path) -> None:
    run = _undetected(tmp_path)

    class Boom:
        def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> Any:
            raise RuntimeError("provider down")

    write_advice(run, Boom())
    assert _advice(run)["verified"] is False
    assert "model error" in _advice(run)["note"]
    build_report(run)  # does not raise


def test_flag_script_and_url_are_masked_in_the_fix(tmp_path: Path) -> None:
    run = _undetected(tmp_path)
    nasty = f"leak {FLAG} <script>alert(1)</script> https://evil.example/x"
    model = ScriptedModel([{"tool": "suggest_fix", "args": {"fix": nasty, "rule": GOOD_RULE}}])
    write_advice(run, model)
    assert FLAG not in (run / "advice.json").read_text()  # the flag is masked before it is stored
    html = build_report(run)[0].read_text()
    md = build_report(run)[1].read_text()
    assert FLAG not in html and FLAG not in md
    assert "<script>" not in html  # escaped
    assert "https://evil" not in html  # scheme defused


def test_no_flag_value_reaches_the_model(tmp_path: Path) -> None:
    run = _undetected(tmp_path)
    seen: list[str] = []

    class Spy:
        def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> Any:
            seen.append(json.dumps(messages))
            return ScriptedModel([{"tool": "suggest_fix", "args": {"fix": "fix", "rule": GOOD_RULE}}]).call(
                messages, tools
            )

    write_advice(run, Spy())
    assert seen and FLAG not in seen[0]  # the prompt never carries the flag value


def test_no_advice_for_a_detected_objective(tmp_path: Path) -> None:
    run = _undetected(tmp_path, alert=True)  # blue alerted -> exploited_detected, not undetected
    model = ScriptedModel([{"tool": "suggest_fix", "args": {"fix": "fix", "rule": GOOD_RULE}}])
    write_advice(run, model)
    assert json.loads((run / "advice.json").read_text()) == []  # nothing to advise on
