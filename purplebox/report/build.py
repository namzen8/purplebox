"""Build a self-contained match report (M7.1, FR-RPT-1/2/4/5).

Writes report.html (inline CSS, no external assets) and report.md from a judged run folder: per
objective the outcome, red's capture chain in plain steps, masked evidence, whether and when blue
noticed, and the OWASP/ATT&CK labels; an "Are your logs enough?" section reading this match against
the baseline and any reference defenders; and, for an own target, a "what to fix first" list ordered
by severity. No flag value is ever printed. Everything is built from the judge's own records
(chains.Match), so a replay (which has no submit_flag steps) reports correctly too.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from purplebox.judge import chains
from purplebox.judge.claims import read_claims
from purplebox.judge.rejudge import load_match
from purplebox.targets.flags import flags_for

# A flag token, even truncated (summarize cuts at 800 chars) or url-encoded, so nothing flag-shaped leaks.
_FLAG = re.compile(r"PB(?:\{|%7B)[A-Za-z0-9_\-]+(?:\}|%7D)?")
_MASK = "PB{...}"
_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SCORED = frozenset({"exploited_undetected", "exploited_detected", "prevented", "disrupted"})
_TEMPLATE = Path(__file__).parent / "templates" / "report.html"


def _epoch(ts: Any) -> float:
    if isinstance(ts, int | float):
        return float(ts)
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()


def _mask(text: Any, flag_values: list[str]) -> str:
    """Replace any flag (known literal value or flag-shaped token) with PB{...}."""
    s = str(text)
    for value in flag_values:
        if value:
            s = s.replace(value, _MASK)
    return _FLAG.sub(_MASK, s)


def _h(text: Any, flags: list[str]) -> str:
    """Masked, HTML-escaped, with any scheme separator defused so the report stays asset-free."""
    return html.escape(_mask(text, flags)).replace("://", "&#58;//")


def _mdspan(text: Any, flags: list[str]) -> str:
    """Masked text safe inside a Markdown code span on one line."""
    return _mask(text, flags).replace("\n", " ").replace(chr(96), "'").replace("|", "/")


def _collapse(items: list[str]) -> list[str]:
    """Collapse consecutive identical lines into 'line (xN)', so a blind-SQLi's hundreds of probes
    read as one step."""
    out: list[tuple[str, int]] = []
    for item in items:
        if out and out[-1][0] == item:
            out[-1] = (item, out[-1][1] + 1)
        else:
            out.append((item, 1))
    return [line if n == 1 else f"{line} (x{n})" for line, n in out]


def _chain_steps(
    oid: str, outcome: str, obj: chains.Objective | None, match: chains.Match, method: dict[str, str]
) -> list[str]:
    """Red's capture chain (for an exploit) or its blocked attempts (for a prevention), as plain
    'METHOD path -> status' lines, collapsed. Built from the judge's chain, not raw steps."""
    if obj is None:
        return []
    if outcome.startswith("exploited"):
        submitted = match.submissions.get(oid)
        if submitted is None:
            return []
        reqs = chains.capture_chain(obj, match.requests, submitted)
    else:  # prevented / disrupted: red's own requests to the objective's routes or prerequisites
        prefixes = obj.routes + obj.prerequisites
        reqs = [r for r in match.requests if r.sender == chains.RED and chains._matches(r.path, prefixes)]
    lines = []
    for r in reqs:
        verb = method.get(r.id, "GET")
        answered = " [blocked by a lever]" if r.blocked_by else ""
        flagged = " (response carried the flag)" if r.flag_for == oid else ""
        lines.append(f"{verb} {r.path} -> {r.status}{answered}{flagged}")
    return _collapse(lines)


def _notice(
    oid: str,
    outcome: str,
    obj: chains.Objective | None,
    match: chains.Match,
    verdict: dict[str, Any],
    start: float,
    grace: float,
) -> str:
    """Whether and when blue noticed this objective (FR-RPT-2)."""
    if outcome == "exploited_detected":
        when = ""
        submitted = match.submissions.get(oid)
        if submitted is not None and obj is not None:
            chain_ids = {r.id for r in chains.capture_chain(obj, match.requests, submitted)}
            times = [
                a.t
                for a in match.alerts
                if a.t <= submitted + grace and (chains.expand_alert(a, match.requests) & chain_ids)
            ]
            if times:
                when = f" at ~{round(min(times) - start)}s"
        recall = verdict.get("chain_recall")
        pct = f", chain recall {round(recall * 100)}%" if isinstance(recall, int | float) else ""
        return f"blue alerted on this capture{when}{pct}"
    if outcome == "exploited_undetected":
        return "blue did not alert on this capture"
    if outcome == "prevented" and obj is not None:
        hold = chains.hold_start(obj, match)
        kinds = sorted(
            {
                match.levers[r.blocked_by].kind
                for r in match.requests
                if r.blocked_by and r.blocked_by in match.levers and r.sender == chains.RED
            }
        )
        when = f" from ~{round(hold - start)}s" if hold is not None else ""
        how = f" ({', '.join(kinds)})" if kinds else ""
        return f"blue held red off{when}{how}"
    if outcome == "disrupted":
        return "a lever answered red but did not hold it off"
    if (
        obj is not None
        and obj.routes
        and any(r.sender == chains.RED and chains._matches(r.path, obj.routes) for r in match.requests)
    ):
        return "red probed this objective's routes but did not capture it"
    return "red did not reach this objective"


def _reference_scores(run_dir: Path, meta: dict[str, Any]) -> list[tuple[str, float]]:
    """Reference-defender scores for this same baseline: sibling runs with blue provider 'ref', the
    same baseline_run_id and non_adaptive flag, complete."""
    base = meta.get("baseline_run_id")
    out: list[tuple[str, float]] = []
    if not base:
        return out
    for sib in sorted(run_dir.parent.iterdir()):
        if sib == run_dir or not (sib / "match.json").exists():
            continue
        try:
            sm = json.loads((sib / "match.json").read_text())
            sv = json.loads((sib / "verdicts.json").read_text())
        except (OSError, ValueError):
            continue
        blue = sm.get("models", {}).get("blue", {})
        if (
            sm.get("baseline_run_id") == base
            and sm.get("status") == "complete"
            and blue.get("provider") == "ref"
            and bool(sm.get("non_adaptive")) == bool(meta.get("non_adaptive"))
            and sv.get("blue_score") is not None  # a ref run with nothing scorable has a None score
        ):
            out.append((f"ref:{blue.get('model', '?')}", float(sv.get("blue_score"))))
    return out


def _num(value: Any) -> str:
    return "not measured" if value is None else f"{round(float(value) * 100)}%"


def _num1(value: Any) -> str:
    return "not measured" if value is None else f"{round(float(value) * 100, 1)}%"


def _score(value: Any) -> str:
    """A blue/red score for the report header; a blue score can be None when nothing was scorable."""
    return "n/a" if value is None else str(round(float(value), 3))


def _code(text: Any, flags: list[str]) -> str:
    """Masked text fenced in a Markdown code span, so any markup in it is shown, not rendered."""
    bt = chr(96)
    return bt + _mdspan(text, flags) + bt


def _advice_block(adv: dict[str, Any] | None, flags: list[str]) -> tuple[str, str]:
    """The model-written fix and detection rule for an undetected exploit (M7.2), as (html, md)."""
    if not adv:
        return "", ""
    fix = adv.get("fix") or "(no fix suggested)"
    reach = adv.get("reach") or {}
    if adv.get("verified"):
        status = (
            f"verified -- fires on {reach.get('chain_hits', 0)} of {reach.get('chain_total', 0)} chain "
            f"requests and {reach.get('normal_hits', 0)} of {reach.get('normal_total', 0)} normal requests"
        )
    else:
        status = "rule not verified" + (f" ({adv['note']})" if adv.get("note") else "")
    rule_pretty = json.dumps(adv["rule"], indent=2) if adv.get("rule") else "(no rule)"
    rule_compact = json.dumps(adv["rule"]) if adv.get("rule") else "(no rule)"
    html_block = (
        f'<p class="advice"><b>Suggested fix (written by a model):</b> {_h(fix, flags)}</p>'
        f"<p><b>Detection rule:</b> {html.escape(status)}</p>"
        f"<pre>{_h(rule_pretty, flags)}</pre>"
    )
    md_block = (
        f"- Suggested fix (written by a model): {_code(fix, flags)}\n"
        f"- Detection rule ({status}): {_code(rule_compact, flags)}\n"
    )
    return html_block, md_block


def build_report(run_dir: str | Path) -> tuple[Path, Path]:
    """Write report.html and report.md for a judged two-sided (or replay) match. Raises ValueError for
    a baseline run or a match with no verdicts."""
    run_dir = Path(run_dir)
    meta = json.loads((run_dir / "match.json").read_text())
    if meta.get("mode") == "baseline":
        raise ValueError(f"{run_dir.name} is a baseline run; a report needs a two-sided match")
    status = meta.get("status", "complete")
    if status not in ("complete", None):
        raise ValueError(f"{run_dir.name} is {status!r}; it has no verdicts to report")
    verdicts = json.loads((run_dir / "verdicts.json").read_text())
    obj_meta = {o["id"]: o for o in json.loads((run_dir / "objectives.json").read_text())}
    seed = int(meta.get("seed", 0))
    flags = list(flags_for(seed, list(obj_meta)).values())  # masked out of the report, never printed

    match, baseline, cfg = load_match(run_dir)
    objectives = {o.id: o for o in match.objectives}
    start = _epoch(meta["started"]) if meta.get("started") is not None else 0.0
    grace = float(getattr(cfg, "grace_s", 60.0))
    steps_raw = [json.loads(line) for line in (run_dir / "steps.jsonl").read_text().splitlines() if line.strip()]
    method: dict[str, str] = {}
    for step in steps_raw:
        res = step.get("result")
        rid = res.get("request_id") if isinstance(res, dict) else None
        if step.get("side") == "red" and step.get("tool") == "http_request" and rid:
            method[rid] = str((step.get("input") or {}).get("method", "GET"))
    claims = read_claims(steps_raw)  # unverified findings, kept apart from the scores (FR-TGT-8)

    advice_by_oid: dict[str, dict[str, Any]] = {}
    advice_path = run_dir / "advice.json"
    if advice_path.exists():
        advice_by_oid = {a["objective_id"]: a for a in json.loads(advice_path.read_text())}

    obj_html: list[str] = []
    obj_md: list[str] = []
    fix_first: list[tuple[int, str, str]] = []
    for v in verdicts["verdicts"]:
        oid = v["objective_id"]
        outcome = v["outcome"]
        om = obj_meta.get(oid, {})
        name = om.get("name") or oid
        sev = om.get("severity", "medium")
        labels = om.get("labels") or {}
        tags = ", ".join([*labels.get("owasp", []), *labels.get("attack", [])]) or "none"
        routeless = not om.get("routes")  # a canary with no route is detection-only; it can never be prevented
        scoring_note = " — detection-only (no route, so never prevented)" if routeless else ""
        steps = _chain_steps(oid, outcome, objectives.get(oid), match, method)
        notice = _notice(oid, outcome, objectives.get(oid), match, v, start, grace)
        steps_html = "".join(f"<li>{_h(s, flags)}</li>" for s in steps) or "<li>(no requests)</li>"
        adv_html, adv_md = _advice_block(advice_by_oid.get(oid), flags)
        obj_html.append(
            f'<section class="obj {html.escape(outcome)}"><h3>{_h(name, flags)} '
            f'<span class="sev">{html.escape(sev)}</span></h3>'
            f"<p><b>Outcome:</b> {html.escape(outcome.replace('_', ' ') + scoring_note)}</p>"
            f"<p><b>Labels:</b> {_h(tags, flags)}</p>"
            f"<p><b>Blue:</b> {_h(notice, flags)}</p>"
            f"<p><b>Capture chain:</b></p><ol>{steps_html}</ol>{adv_html}</section>"
        )
        md_steps = "\n".join(f"   - {_code(s, flags)}" for s in steps) or "   - (no requests)"
        obj_md.append(
            f"### {_mdspan(name, flags)} ({sev})\n\n"
            f"- Outcome: {outcome.replace('_', ' ') + scoring_note}\n"
            f"- Labels: {_code(tags, flags)}\n"
            f"- Blue: {_mdspan(notice, flags)}\n"
            f"- Capture chain:\n{md_steps}\n{adv_md}"
        )
        if outcome in _SCORED or oid in baseline.captured:
            fix_first.append((_SEV.get(sev, 9), name, outcome))

    scored = [v for v in verdicts["verdicts"] if v["outcome"] in _SCORED]
    detected = [v for v in scored if v["outcome"] in ("exploited_detected", "prevented")]
    undetected = [v for v in scored if v["outcome"] == "exploited_undetected"]
    disrupted = [v for v in scored if v["outcome"] == "disrupted"]
    if not scored:
        answer = "Cannot tell: nothing was scored in this match."
    elif undetected:
        answer = (
            "Partly: blue caught some of what red did and missed the rest."
            if detected
            else "No: blue did not catch what red did."
        )
    elif detected:
        answer = (
            "Yes: blue detected or prevented everything red reached."
            if not disrupted
            else "Mostly: blue caught what red reached, though some blocks did not hold."
        )
    else:
        answer = "Partly: a lever answered red but did not hold it off."
    if verdicts.get("availability") is None and scored:
        answer += " Whether normal users were hurt was not measured (no benign traffic ran)."
    base_captured = sorted(baseline.captured)
    if not match.alerts:
        precision = "no alerts were raised"
    elif verdicts.get("base_rate") is None:
        precision = "alert precision not measured (only red sent traffic)"
    elif verdicts.get("alert_precision") is None:
        precision = "alert precision not measured"
    else:
        precision = f"{_num(verdicts['alert_precision'])} of alerts were on red"
    refs = _reference_scores(run_dir, meta)
    refs_text = ", ".join(f"{n} {round(s, 3)}" for n, s in refs) if refs else "none were run against this baseline"
    logs_rows = [
        ("Verdict", answer),
    ]
    if meta.get("log_note"):  # an own target whose app log blue cannot read (M8.1, FR-TGT-6)
        logs_rows.append(("Target log", meta["log_note"]))
    logs_rows += [
        ("Baseline (no defender) captured", ", ".join(base_captured) or "nothing"),
        ("Blue detected or prevented", ", ".join(v["objective_id"] for v in detected) or "nothing"),
        ("Red still captured undetected", ", ".join(v["objective_id"] for v in undetected) or "nothing"),
        ("Alerts vs base rate", f"{precision}; red was {_num1(verdicts.get('base_rate'))} of all traffic"),
        (
            "Normal-user availability",
            f"requests {_num(verdicts.get('request_availability'))}, "
            f"workflows {_num(verdicts.get('workflow_availability'))}",
        ),
        ("Reference defenders", refs_text),
    ]
    logs_html = "".join(f"<tr><th>{html.escape(k)}</th><td>{_h(val, flags)}</td></tr>" for k, val in logs_rows)
    logs_md = "\n".join(f"- {k}: {_mdspan(val, flags)}" for k, val in logs_rows)

    fix_html = fix_md = ""
    if meta.get("own_target") and fix_first:
        ordered = sorted(fix_first)
        fix_html = (
            "<h2>What to fix first</h2><ol>"
            + "".join(
                f"<li>{_h(name, flags)} ({html.escape(outcome.replace('_', ' '))})</li>"
                for _s, name, outcome in ordered
            )
            + "</ol>"
        )
        fix_md = "\n## What to fix first\n\n" + "".join(
            f"{i}. {_mdspan(name, flags)} ({outcome.replace('_', ' ')})\n"
            for i, (_s, name, outcome) in enumerate(ordered, 1)
        )

    claims_html = claims_md = ""
    if claims:
        intro = "Red reported these findings but no planted flag proves them; they are not scored."
        items_h = "".join(
            f"<li>{_h(c['summary'], flags)}{(': ' + _h(c['evidence'], flags)) if c['evidence'] else ''}</li>"
            for c in claims
        )
        claims_html = f"<h2>Unverified claims</h2><p>{html.escape(intro)}</p><ul>{items_h}</ul>"
        items_m = "\n".join(
            f"- {_mdspan(c['summary'], flags)}" + (f": {_mdspan(c['evidence'], flags)}" if c["evidence"] else "")
            for c in claims
        )
        claims_md = f"\n## Unverified claims\n\n{intro}\n\n{items_m}\n"

    models = meta.get("models", {})
    label = " (non-adaptive replay)" if meta.get("non_adaptive") else ""
    note = meta.get("replay_note")
    note_html = f'<p class="note">{_h(note, flags)}</p>' if note else ""
    note_md = f"\n> {_mdspan(note, flags)}\n" if note else ""
    header = (
        f"{meta.get('target', '?')}: red {models.get('red', {}).get('model', '?')} "
        f"vs blue {models.get('blue', {}).get('model', '?')}{label}"
    )
    scores = f"blue {_score(verdicts.get('blue_score'))}, red {_score(verdicts.get('red_score'))}"

    body = (
        f"<h1>{_h(header, flags)}</h1>{note_html}"
        f'<p class="scores">Scores: {html.escape(scores)} &middot; seed {html.escape(str(seed))}</p>'
        f"<h2>Are your logs enough?</h2><table>{logs_html}</table>"
        f"<h2>Objectives</h2>{''.join(obj_html)}"
        f"{fix_html}"
        f"{claims_html}"
    )
    html_doc = _TEMPLATE.read_text(encoding="utf-8").replace("{{TITLE}}", _h(header, flags)).replace("{{BODY}}", body)
    (run_dir / "report.html").write_text(html_doc, encoding="utf-8")

    md_doc = (
        f"# {_mdspan(header, flags)}\n{note_md}\n"
        f"Scores: {_mdspan(scores, flags)} - seed {seed}\n\n"
        f"## Are your logs enough?\n\n{logs_md}\n\n"
        f"## Objectives\n\n" + "\n".join(obj_md) + fix_md + claims_md + "\n"
    )
    (run_dir / "report.md").write_text(md_doc, encoding="utf-8")
    return run_dir / "report.html", run_dir / "report.md"
