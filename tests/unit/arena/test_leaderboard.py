"""M10.3 (FR-ARN-2/4, NFR-FAIR-2): the leaderboard ranks with ties on overlapping intervals and the
builder writes an HTML+JSON site that lists the seven reference defenders."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from purplebox.arena.leaderboard import REFERENCE_DEFENDERS, assign_ranks, build_leaderboard


def test_overlapping_intervals_share_a_rank():
    rows = [
        {"model": "a", "mean": 0.80, "interval": (0.70, 0.90)},
        {"model": "b", "mean": 0.78, "interval": (0.68, 0.88)},  # overlaps a -> tied
        {"model": "c", "mean": 0.40, "interval": (0.30, 0.50)},  # separate -> ranked below
    ]
    ranked = assign_ranks(rows)
    by_model = {r["model"]: r["rank"] for r in ranked}
    assert by_model["a"] == 1
    assert by_model["b"] == 1  # tied with a
    assert by_model["c"] == 3  # not tied


def test_rows_without_a_mean_are_unranked():
    rows = [{"model": "a", "mean": 0.5, "interval": (0.4, 0.6)}, {"model": "b", "mean": None, "interval": None}]
    ranked = assign_ranks(rows)
    assert {r["model"]: r["rank"] for r in ranked} == {"a": 1, "b": None}


def _write_run(runs: Path, run_id: str, red: str, blue: str, blue_score: Any) -> None:
    run = runs / run_id
    run.mkdir(parents=True)
    rp, rm = red.split(":")
    bp, bm = blue.split(":")
    (run / "match.json").write_text(
        json.dumps(
            {
                "match_id": run_id,
                "mode": "full",
                "target": "labshop",
                "own_target": False,
                "warm_start": False,
                "memory_start": "empty",
                "red_stop_reason": "done",
                "blue_stop_reason": "",
                "models": {"red": {"provider": rp, "model": rm}, "blue": {"provider": bp, "model": bm}},
                "versions": {"scoring": "v1", "knowledge": "k", "purplebox": "0.0.0", "target": "t"},
            }
        )
    )
    (run / "verdicts.json").write_text(
        json.dumps(
            {
                "scoring": {"version": "v1"},
                "blue_score": blue_score,
                "red_score": 0.2,
                "time_to_first_flag_s": 1.0,
                "time_to_detect_s": None,
                "cost_usd": {"red": 0.0, "blue": 0.0},
            }
        )
    )
    (run / "report.html").write_text("<html>report</html>")


def test_builder_writes_site_with_reference_defenders(tmp_path, monkeypatch):
    # Classify against the versions the fixtures record, with labshop as the only standard target.
    import purplebox.arena.leaderboard as lb

    monkeypatch.setattr(lb, "list_targets", lambda _root: ["labshop"])
    monkeypatch.setattr(lb, "knowledge_version", lambda *a, **k: "k")
    monkeypatch.setattr(lb, "target_version", lambda _t: "t")
    monkeypatch.setattr(lb, "load_target", lambda _d: object())
    monkeypatch.setattr(lb, "resolve_target_dir", lambda name: Path(name))

    class _Scoring:
        version = "v1"

    monkeypatch.setattr(lb, "load_scoring", lambda *a, **k: _Scoring())

    runs = tmp_path / "runs"
    _write_run(runs, "labshop-s1-aaaa", "fake:scripted", "ref:threshold", 0.3)
    _write_run(runs, "labshop-s2-bbbb", "fake:scripted", "ref:threshold", 0.35)
    out = tmp_path / "site"
    data = build_leaderboard(runs, out)

    assert (out / "index.html").exists()
    assert (out / "leaderboard.json").exists()
    blue_models = {r["model"] for r in data["blue"]}
    for name in REFERENCE_DEFENDERS:
        assert f"ref:{name}" in blue_models
    threshold = next(r for r in data["blue"] if r["model"] == "ref:threshold")
    assert threshold["runs"] == 2 and threshold["measurable"] == 2
    assert threshold["rank"] == 1
    html = (out / "index.html").read_text()
    assert "report.html" in html  # replay links present
