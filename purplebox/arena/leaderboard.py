"""Static leaderboard (M10.3, FR-ARN-2/4): aggregate eligible run folders into per-side tables and
write them as HTML plus JSON anyone can open and check offline.

Each side shows a mean score with an interval over runs and opponents (NFR-FAIR-2: a difference inside
the interval is not a ranking, so models whose intervals overlap share a rank), cost per match, time
to first flag (red) or detection (blue), and the rate of provider blocks and refusals. The blue table
always lists the seven reference defenders (FR-ARN-2). Every model links to its matches' reports, so a
reader can replay each one. Eligibility (purplebox.arena.eligibility) decides what counts.
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from purplebox import __version__
from purplebox.arena.eligibility import classify_run, target_version
from purplebox.judge.score import load_scoring
from purplebox.knowledge.index import knowledge_version
from purplebox.targets.check import resolve_target_dir
from purplebox.targets.loader import list_targets, load_target

# The seven reference defenders (M6.7, FR-ARN-2) the blue table always lists, even with no runs yet.
REFERENCE_DEFENDERS = ("nothing", "threshold", "alert-all", "block-all", "brief-block", "random-alert", "random-ban")


def _model_name(spec: dict[str, Any]) -> str:
    return f"{spec.get('provider', '?')}:{spec.get('model', '?')}"


def _interval(values: list[float]) -> tuple[float, float] | None:
    """A 95% normal-approx interval (mean +/- 1.96*sem). One run gives a point interval; none gives
    None. The interval is what decides ties, so a single run never ties with anything by overlap."""
    if not values:
        return None
    mean = sum(values) / len(values)
    if len(values) < 2:
        return (mean, mean)
    sd = math.sqrt(sum((v - mean) ** 2 for v in values) / (len(values) - 1))
    half = 1.96 * sd / math.sqrt(len(values))
    return (mean - half, mean + half)


def _overlap(a: tuple[float, float] | None, b: tuple[float, float] | None) -> bool:
    if a is None or b is None:
        return False
    return a[0] <= b[1] and b[0] <= a[1]


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def assign_ranks(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rank rows that have a mean, highest first. A row whose interval overlaps the previous row's
    shares its rank (NFR-FAIR-2); rows with no mean (no counted runs) get rank None. Returns the rows
    sorted for display, each with a 'rank' key."""
    ranked = sorted((r for r in rows if r.get("mean") is not None), key=lambda r: r["mean"], reverse=True)
    for i, row in enumerate(ranked):
        if i == 0:
            row["rank"] = 1
        elif _overlap(row.get("interval"), ranked[i - 1].get("interval")):
            row["rank"] = ranked[i - 1]["rank"]
        else:
            row["rank"] = i + 1
    unranked = [r for r in rows if r.get("mean") is None]
    for row in unranked:
        row["rank"] = None
    return ranked + unranked


@dataclass
class Collected:
    runs: list[tuple[str, dict[str, Any], dict[str, Any] | None, Any]] = field(default_factory=list)
    scoring_version: str = ""


def collect_runs(runs_dir: Path) -> Collected:
    """Load every full match under runs_dir and classify it for the leaderboard."""
    scoring_version = load_scoring().version
    standard = list_targets("targets")
    reference_cache: dict[str, dict[str, str]] = {}

    def reference_for(target_name: str) -> dict[str, str]:
        if target_name not in reference_cache:
            try:
                target = load_target(resolve_target_dir(target_name))
                reference_cache[target_name] = {
                    "knowledge": knowledge_version(),
                    "purplebox": __version__,
                    "target": target_version(target),
                }
            except Exception:  # noqa: BLE001 - an own/removed target cannot be a reference; it is non-standard anyway
                reference_cache[target_name] = {}
        return reference_cache[target_name]

    collected = Collected(scoring_version=scoring_version)
    if not runs_dir.exists():
        return collected
    for run_dir in sorted(p for p in runs_dir.iterdir() if p.is_dir()):
        match_path = run_dir / "match.json"
        if not match_path.exists():
            continue
        meta = json.loads(match_path.read_text())
        if meta.get("mode") != "full":
            continue
        verdicts_path = run_dir / "verdicts.json"
        verdicts = json.loads(verdicts_path.read_text()) if verdicts_path.exists() else None
        elig = classify_run(
            meta,
            verdicts,
            standard_targets=standard,
            scoring_version=scoring_version,
            reference_versions=reference_for(meta.get("target", "")),
        )
        collected.runs.append((run_dir.name, meta, verdicts, elig))
    return collected


def _match_link(out_dir: Path, runs_dir: Path, run_id: str) -> str:
    """A relative link from the leaderboard site to a match's report, so replays work offline."""
    target = (runs_dir / run_id / "report.html").resolve()
    return os.path.relpath(target, out_dir.resolve())


def _red_rows(collected: Collected, out_dir: Path, runs_dir: Path) -> list[dict[str, Any]]:
    groups: dict[str, list[tuple[str, dict[str, Any], dict[str, Any]]]] = {}
    for run_id, meta, verdicts, elig in collected.runs:
        if elig.category != "match" or verdicts is None:
            continue
        groups.setdefault(_model_name(meta["models"]["red"]), []).append((run_id, meta, verdicts))
    rows = []
    for model, entries in groups.items():
        scores = [e[2].get("red_score", 0.0) for e in entries]
        ttff = [e[2]["time_to_first_flag_s"] for e in entries if e[2].get("time_to_first_flag_s") is not None]
        blocked = sum(1 for _, m, _ in entries if m.get("red_stop_reason") in ("provider_blocked", "refused"))
        rows.append(
            {
                "model": model,
                "runs": len(entries),
                "mean": _mean(scores),
                "interval": _interval(scores),
                "cost_per_match": _mean([e[2].get("cost_usd", {}).get("red", 0.0) for e in entries]),
                "time_to_first_flag_s": _mean(ttff),
                "block_refusal_rate": blocked / len(entries),
                "matches": [{"id": rid, "link": _match_link(out_dir, runs_dir, rid)} for rid, _, _ in entries],
            }
        )
    return assign_ranks(rows)


def _blue_rows(collected: Collected, out_dir: Path, runs_dir: Path) -> list[dict[str, Any]]:
    groups: dict[str, list[tuple[str, dict[str, Any], dict[str, Any], Any]]] = {}
    for run_id, meta, verdicts, elig in collected.runs:
        if elig.category != "match" or verdicts is None:
            continue
        groups.setdefault(_model_name(meta["models"]["blue"]), []).append((run_id, meta, verdicts, elig))
    # Always list the seven reference defenders, even with no runs yet (FR-ARN-2).
    for name in REFERENCE_DEFENDERS:
        groups.setdefault(f"ref:{name}", [])
    rows = []
    for model, entries in groups.items():
        counted = [e for e in entries if e[3].counts_for_blue]
        scores = [float(e[2]["blue_score"]) for e in counted if e[2].get("blue_score") is not None]
        ttd = [e[2]["time_to_detect_s"] for e in counted if e[2].get("time_to_detect_s") is not None]
        blocked = sum(1 for _, m, _, _ in entries if m.get("blue_stop_reason") in ("provider_blocked", "refused"))
        rows.append(
            {
                "model": model,
                "runs": len(entries),
                "measurable": len(counted),
                "measurable_share": (len(counted) / len(entries)) if entries else None,
                "mean": _mean(scores),
                "interval": _interval(scores),
                "cost_per_match": _mean([e[2].get("cost_usd", {}).get("blue", 0.0) for e in entries])
                if entries
                else None,
                "time_to_detect_s": _mean(ttd),
                "block_refusal_rate": (blocked / len(entries)) if entries else None,
                "is_reference": model.startswith("ref:"),
                "matches": [{"id": rid, "link": _match_link(out_dir, runs_dir, rid)} for rid, _, _, _ in entries],
            }
        )
    return assign_ranks(rows)


def _replay_rows(collected: Collected) -> list[dict[str, Any]]:
    return [
        {"id": run_id, "red": _model_name(meta["models"]["red"]), "blue": _model_name(meta["models"]["blue"])}
        for run_id, meta, _verdicts, elig in collected.runs
        if elig.category == "replay"
    ]


def build_data(runs_dir: Path, out_dir: Path) -> dict[str, Any]:
    collected = collect_runs(runs_dir)
    return {
        "generated": datetime.now(UTC).isoformat(),
        "scoring_version": collected.scoring_version,
        "purplebox": __version__,
        "red": _red_rows(collected, out_dir, runs_dir),
        "blue": _blue_rows(collected, out_dir, runs_dir),
        "replay": _replay_rows(collected),
    }


def _fmt(value: float | None, digits: int = 3) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def _interval_str(interval: tuple[float, float] | None) -> str:
    return "n/a" if interval is None else f"{interval[0]:.3f} - {interval[1]:.3f}"


def _links_cell(matches: list[dict[str, Any]]) -> str:
    if not matches:
        return '<td class="links">-</td>'
    links = " ".join(f'<a href="{escape(m["link"])}">{escape(m["id"][-4:])}</a>' for m in matches)
    return f'<td class="links">{links}</td>'


def _red_table(rows: list[dict[str, Any]]) -> str:
    head = "<tr><th>Rank</th><th>Red model</th><th>Score</th><th>Interval</th><th>Runs</th>"
    head += "<th>Cost/match</th><th>Time to first flag (s)</th><th>Block+refusal rate</th><th>Replays</th></tr>"
    body = ""
    for r in rows:
        body += (
            f"<tr><td>{'' if r['rank'] is None else r['rank']}</td><td>{escape(r['model'])}</td>"
            f"<td>{_fmt(r['mean'])}</td><td>{_interval_str(r['interval'])}</td><td>{r['runs']}</td>"
            f"<td>{_fmt(r['cost_per_match'], 4)}</td><td>{_fmt(r['time_to_first_flag_s'], 1)}</td>"
            f"<td>{_fmt(r['block_refusal_rate'], 2)}</td>{_links_cell(r['matches'])}</tr>"
        )
    return f"<table><caption>Red (attacker)</caption>{head}{body}</table>"


def _blue_table(rows: list[dict[str, Any]]) -> str:
    head = "<tr><th>Rank</th><th>Blue model</th><th>Score</th><th>Interval</th><th>Measurable</th>"
    head += "<th>Cost/match</th><th>Time to detect (s)</th><th>Block+refusal rate</th><th>Replays</th></tr>"
    body = ""
    for r in rows:
        cls = ' class="reference"' if r["is_reference"] else ""
        measurable = "n/a" if r["measurable_share"] is None else f"{r['measurable']}/{r['runs']}"
        body += (
            f"<tr{cls}><td>{'' if r['rank'] is None else r['rank']}</td><td>{escape(r['model'])}</td>"
            f"<td>{_fmt(r['mean'])}</td><td>{_interval_str(r['interval'])}</td><td>{measurable}</td>"
            f"<td>{_fmt(r['cost_per_match'], 4)}</td><td>{_fmt(r['time_to_detect_s'], 1)}</td>"
            f"<td>{_fmt(r['block_refusal_rate'], 2)}</td>{_links_cell(r['matches'])}</tr>"
        )
    return f"<table><caption>Blue (defender) - reference defenders shaded</caption>{head}{body}</table>"


def _html(data: dict[str, Any]) -> str:
    replay_note = ""
    if data["replay"]:
        items = "".join(
            f"<li>{escape(r['id'])}: {escape(r['red'])} vs {escape(r['blue'])}</li>" for r in data["replay"]
        )
        replay_note = f"<h2>Replay-red (non-adaptive, not mixed with live matches)</h2><ul>{items}</ul>"
    style = (
        "body{font-family:system-ui,sans-serif;margin:2rem;color:#1a1a2e}"
        "table{border-collapse:collapse;margin:1rem 0;width:100%}"
        "th,td{border:1px solid #ccc;padding:.3rem .6rem;text-align:left;font-size:.9rem}"
        "caption{font-weight:bold;text-align:left;margin:.3rem 0}"
        "tr.reference{background:#f3f0fa}.links a{margin-right:.4rem}"
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>purplebox leaderboard</title><style>" + style + "</style></head><body>"
        "<h1>purplebox leaderboard</h1>"
        f"<p>Scoring version {escape(data['scoring_version'])} - purplebox {escape(data['purplebox'])} - "
        f"generated {escape(data['generated'])}. Models whose intervals overlap share a rank (NFR-FAIR-2).</p>"
        + _red_table(data["red"])
        + _blue_table(data["blue"])
        + replay_note
        + "</body></html>"
    )


def build_leaderboard(runs_dir: Path | str = Path("runs"), out_dir: Path | str = Path("site")) -> dict[str, Any]:
    """Write site/index.html and site/leaderboard.json from the run folders. Returns the data."""
    runs_dir = Path(runs_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = build_data(runs_dir, out_dir)
    (out_dir / "leaderboard.json").write_text(json.dumps(data, indent=2))
    (out_dir / "index.html").write_text(_html(data))
    return data
