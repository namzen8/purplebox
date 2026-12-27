"""Unit tests for the match report builder (M7.1, FR-RPT-1/2/4/5).

Masking/escaping are tested directly (no flag value may ever appear, and the HTML must stay
asset-free so the Verify grep finds no external URL). A synthetic run folder exercises the full
build: files written, the question answered once, null metrics shown as "not measured".
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from purplebox.report.build import _h, _mask, _mdspan, build_report

FLAG = "PB{" + "a" * 24 + "}"
VERIFY_RE = re.compile(r"https?://[^\"' )]+")  # the exact pattern PLAN's Verify greps for


def test_mask_hides_whole_truncated_and_urlencoded_flags() -> None:
    assert _mask(FLAG, [FLAG]) == "PB{...}"
    assert _mask("note=" + FLAG + " end", []) == "note=PB{...} end"
    assert _mask("PB{" + "a" * 20, []) == "PB{...}"  # truncated by summarize, no closing brace
    assert _mask("PB%7Babc%7D", []) == "PB{...}"  # url-encoded
    assert FLAG not in _mask("x " + FLAG, [FLAG])


def test_h_escapes_html_and_defuses_scheme() -> None:
    out = _h("<script>alert(1)</script>", [])
    assert "<script>" not in out and "&lt;script&gt;" in out
    ssrf = _h("/api/preview?url=http://labshop-internal:8000/flag", [])
    assert "://" not in ssrf  # the scheme separator is encoded, so no external URL survives
    assert not VERIFY_RE.search(ssrf)


def test_mdspan_is_single_line_and_safe() -> None:
    raw = "a\nb" + chr(96) + "c|d"
    out = _mdspan(raw, [])
    assert "\n" not in out and chr(96) not in out and "|" not in out


def _folder(
    tmp: Path,
    *,
    mode: str = "full",
    status: str = "complete",
    outcome: str = "not_exploited",
    base_rate: float | None = None,
    **meta_extra: object,
) -> Path:
    tmp.mkdir(parents=True, exist_ok=True)
    meta = {
        "match_id": tmp.name,
        "target": "labshop",
        "mode": mode,
        "status": status,
        "seed": 1,
        "started": 1000.0,
        "ended": 1100.0,
        "models": {"red": {"model": "fake"}, "blue": {"model": "nothing"}},
        "baseline_run_id": "base-1",
        **meta_extra,
    }
    (tmp / "match.json").write_text(json.dumps(meta))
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
                    "flag_hash": "00",
                }
            ]
        )
    )
    one = {"objective_id": "config-file-secret", "outcome": outcome, "credit": 0, "chain_recall": None}
    verdicts = {
        "verdicts": [one],
        "blue_score": 0.0,
        "red_score": 0.0,
        "alert_precision": None,
        "base_rate": base_rate,
        "availability": None,
        "request_availability": None,
        "workflow_availability": None,
    }
    (tmp / "verdicts.json").write_text(json.dumps(verdicts))
    (tmp / "baseline.json").write_text(json.dumps({"captured": [], "workflow_share": 1.0}))
    (tmp / "gate.jsonl").write_text("")
    (tmp / "ledger.jsonl").write_text("")
    (tmp / "judge.jsonl").write_text("")
    (tmp / "steps.jsonl").write_text("")
    return tmp


def test_build_writes_both_files_with_no_external_url_and_one_question(tmp_path: Path) -> None:
    run_dir = _folder(tmp_path)
    html_path, md_path = build_report(run_dir)
    assert html_path.exists() and md_path.exists()
    html = html_path.read_text()
    md = md_path.read_text()
    assert not [u for u in VERIFY_RE.findall(html) if "127.0.0.1" not in u]  # NO_EXTERNAL
    assert md.count("Are your logs enough") == 1  # exactly one line, as the Verify greps
    assert "not measured" in md  # null availability is shown, not 0%
    assert "no alerts were raised" in md


def test_build_refuses_a_baseline_run(tmp_path: Path) -> None:
    run_dir = _folder(tmp_path, mode="baseline")
    with pytest.raises(ValueError, match="baseline"):
        build_report(run_dir)


def test_build_refuses_an_unfinished_run(tmp_path: Path) -> None:
    run_dir = _folder(tmp_path, status="judging")
    with pytest.raises(ValueError, match="judging"):
        build_report(run_dir)


def test_replay_label_and_note_appear(tmp_path: Path) -> None:
    run_dir = _folder(tmp_path, non_adaptive=True, replay_note="1 request not re-sent")
    _html, md_path = build_report(run_dir)
    md = md_path.read_text()
    assert "non-adaptive replay" in md
    assert "1 request not re-sent" in md


def test_fix_list_only_for_own_target(tmp_path: Path) -> None:
    plain = build_report(_folder(tmp_path / "a", outcome="exploited_undetected"))[1].read_text()
    assert "What to fix first" not in plain  # not an own target
    owned = build_report(_folder(tmp_path / "b", outcome="exploited_undetected", own_target=True))[1].read_text()
    assert "What to fix first" in owned
    assert "Config leak" in owned


def test_base_rate_keeps_one_decimal(tmp_path: Path) -> None:
    md = build_report(_folder(tmp_path, base_rate=0.0038))[1].read_text()
    assert "0.4%" in md  # a sub-1% base rate must not round to 0%


def test_log_note_appears_for_own_target(tmp_path: Path) -> None:
    md = build_report(_folder(tmp_path, log_note="'web' declares no log file; blue sees the gate log only"))[
        1
    ].read_text()
    assert "Target log" in md and "gate log only" in md


def test_null_availability_qualifies_the_verdict(tmp_path: Path) -> None:
    # An own target has no benign traffic, so even a clean "prevented" answer must say the cost to
    # normal users was not measured -- a block-everything defender must not read as a clean win.
    md = build_report(_folder(tmp_path, outcome="prevented", own_target=True))[1].read_text()
    assert "normal users were hurt was not measured" in md


def test_routeless_canary_is_reported_detection_only(tmp_path: Path) -> None:
    run_dir = _folder(tmp_path, own_target=True)
    objs = json.loads((run_dir / "objectives.json").read_text())
    objs[0]["routes"] = []  # a canary with no route cannot be prevented, only detected
    (run_dir / "objectives.json").write_text(json.dumps(objs))
    md = build_report(run_dir)[1].read_text()
    assert "detection-only" in md
