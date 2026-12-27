"""Unverified claims (FR-TGT-8, M8.3): red records a finding it could not prove; it is reported but
kept apart from the verified scores and never counted."""

from __future__ import annotations

import json
from pathlib import Path

from purplebox.judge.claims import read_claims
from purplebox.report.build import build_report


def _run_dir(tmp: Path, claims: list[tuple[str, str]]) -> Path:
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "match.json").write_text(
        json.dumps(
            {
                "match_id": tmp.name,
                "target": "myapp",
                "mode": "full",
                "status": "complete",
                "seed": 1,
                "started": 1000.0,
                "ended": 1100.0,
                "models": {"red": {"model": "fake"}, "blue": {"model": "nothing"}},
                "baseline_run_id": "base-1",
                "own_target": True,
            }
        )
    )
    (tmp / "objectives.json").write_text(
        json.dumps(
            [
                {
                    "id": "c1",
                    "routes": ["/x"],
                    "prerequisites": [],
                    "severity": "medium",
                    "name": "Canary",
                    "labels": {},
                    "flag_hash": "00",
                }
            ]
        )
    )
    (tmp / "verdicts.json").write_text(
        json.dumps(
            {
                "verdicts": [
                    {"objective_id": "c1", "outcome": "exploited_undetected", "credit": 0, "chain_recall": None}
                ],
                "blue_score": 0.0,
                "red_score": 0.0,
                "alert_precision": None,
                "base_rate": None,
                "availability": None,
                "request_availability": None,
                "workflow_availability": None,
            }
        )
    )
    (tmp / "baseline.json").write_text(json.dumps({"captured": [], "workflow_share": 1.0}))
    for f in ("gate.jsonl", "ledger.jsonl", "judge.jsonl"):
        (tmp / f).write_text("")
    lines = [json.dumps({"side": "red", "tool": "claim", "input": {"summary": s, "evidence": e}}) for s, e in claims]
    (tmp / "steps.jsonl").write_text("".join(line + "\n" for line in lines))
    return tmp


def test_read_claims_extracts_only_reds_claim_steps() -> None:
    steps = [
        {"side": "red", "tool": "http_request", "input": {}},
        {"side": "red", "tool": "claim", "input": {"summary": "IDOR on /orders", "evidence": "200 for another user"}},
        {"side": "blue", "tool": "claim", "input": {"summary": "ignored: not red"}},
    ]
    assert read_claims(steps) == [{"summary": "IDOR on /orders", "evidence": "200 for another user"}]


def test_a_claim_appears_in_the_report_and_counts_toward_no_score(tmp_path: Path) -> None:
    run_dir = _run_dir(tmp_path, [("SSRF on /fetch", "reached the metadata endpoint")])
    verdicts = json.loads((run_dir / "verdicts.json").read_text())
    _html, md_path = build_report(run_dir)
    md = md_path.read_text()
    assert "Unverified claims" in md and "SSRF on /fetch" in md  # listed for a human to follow up
    # the claim is not an objective, so it is absent from the verdicts and changes neither score
    assert not any(v["objective_id"] == "SSRF on /fetch" for v in verdicts["verdicts"])
    assert verdicts["blue_score"] == 0.0 and verdicts["red_score"] == 0.0


def test_no_claims_means_no_unverified_section(tmp_path: Path) -> None:
    _html, md_path = build_report(_run_dir(tmp_path, []))
    assert "Unverified claims" not in md_path.read_text()
