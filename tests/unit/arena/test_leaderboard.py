"""M10.3 (FR-ARN-2/4, NFR-FAIR-2): the leaderboard ranks only over at least five runs, gives models
with overlapping intervals the same rank (transitively), and the builder writes an HTML+JSON site
that lists the seven reference defenders."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from purplebox import __version__
from purplebox.arena.leaderboard import REFERENCE_DEFENDERS, assign_ranks, build_leaderboard


def _row(model: str, mean: float | None, interval, runs: int, counted: int | None = None) -> dict[str, Any]:
    return {
        "model": model,
        "mean": mean,
        "interval": interval,
        "runs": runs,
        "counted": runs if counted is None else counted,
    }


def test_overlapping_intervals_share_a_rank():
    rows = [
        _row("a", 0.80, (0.70, 0.90), 5),
        _row("b", 0.78, (0.68, 0.88), 5),  # overlaps a -> tied
        _row("c", 0.40, (0.30, 0.50), 5),  # separate -> ranked below
    ]
    by_model = {r["model"]: r["rank"] for r in assign_ranks(rows)}
    assert by_model == {"a": 1, "b": 1, "c": 3}


def test_ties_are_transitive_through_a_wide_interval():
    # A's wide interval overlaps both others, so all three are one tied group (the advisor's case).
    rows = [
        _row("a", 0.80, (0.30, 1.30), 5),
        _row("b", 0.70, (0.69, 0.71), 5),
        _row("c", 0.60, (0.59, 0.61), 5),
    ]
    by_model = {r["model"]: r["rank"] for r in assign_ranks(rows)}
    assert by_model == {"a": 1, "b": 1, "c": 1}


def test_fewer_than_five_runs_is_not_ranked():
    rows = [_row("a", 0.5, (0.4, 0.6), 4), _row("b", 0.3, (0.2, 0.4), 5)]
    by_model = {r["model"]: r["rank"] for r in assign_ranks(rows)}
    assert by_model == {"a": None, "b": 1}


def test_runs_left_out_of_the_mean_do_not_count_toward_the_rank_gate():
    # Five eligible runs but only two scored into the mean: not enough to rank (NFR-FAIR-2).
    rows = [_row("a", 0.5, (0.4, 0.6), 5, counted=2), _row("b", 0.3, (0.2, 0.4), 5)]
    by_model = {r["model"]: r["rank"] for r in assign_ranks(rows)}
    assert by_model == {"a": None, "b": 1}


def test_rows_without_a_mean_are_unranked():
    rows = [_row("a", 0.5, (0.4, 0.6), 5), _row("b", None, None, 0)]
    by_model = {r["model"]: r["rank"] for r in assign_ranks(rows)}
    assert by_model == {"a": 1, "b": None}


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
                "versions": {"scoring": "v2", "knowledge": "k", "purplebox": __version__, "target": "t"},
            }
        )
    )
    (run / "verdicts.json").write_text(
        json.dumps(
            {
                "scoring": {"version": "v2"},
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
    import purplebox.arena.leaderboard as lb

    monkeypatch.setattr(lb, "list_targets", lambda _root: ["labshop"])
    monkeypatch.setattr(lb, "knowledge_version", lambda *a, **k: "k")
    monkeypatch.setattr(lb, "target_version", lambda _t: "t")
    monkeypatch.setattr(lb, "load_target", lambda _d: object())
    monkeypatch.setattr(lb, "resolve_target_dir", lambda name: Path(name))

    class _Scoring:
        version = "v2"

    monkeypatch.setattr(lb, "load_scoring_version", lambda *a, **k: _Scoring())

    runs = tmp_path / "runs"
    for i in range(5):  # at least MIN_RANK_RUNS so the row is ranked
        _write_run(runs, f"labshop-s{i}-xxxx{i}", "fake:scripted", "ref:threshold", 0.3 + i * 0.01)
    out = tmp_path / "site"
    data = build_leaderboard(runs, out)

    assert (out / "index.html").exists()
    assert (out / "leaderboard.json").exists()
    blue_models = {r["model"] for r in data["blue"]}
    for name in REFERENCE_DEFENDERS:
        assert f"ref:{name}" in blue_models
    threshold = next(r for r in data["blue"] if r["model"] == "ref:threshold")
    assert threshold["runs"] == 5 and threshold["measurable"] == 5
    assert threshold["rank"] == 1
    assert "report.html" in (out / "index.html").read_text()  # replay links present
