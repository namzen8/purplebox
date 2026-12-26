"""Model-written fix and detection rule for each undetected exploit (M7.2, FR-RPT-3).

After a match, for every objective red captured that blue never alerted on, a model is asked (through
the same Model interface and audit path as red and blue, one suggest_fix tool call) for a plain-English
fix and one Sigma-subset detection rule. The rule is verified the way the judge judges a detection: it
is parsed and run over the same gate events blue saw (blue.logs normalisation and redaction), and it
counts as verified when it fires on at least one request of the capture chain. A rule that fails to
parse or does not fire is retried once, then kept as "rule not verified" with the fix still shown.
No flag value is ever sent to the model or written out.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from purplebox.blue import logs as blue_logs
from purplebox.blue.rules import RegexTimeout, evaluate, parse_rule
from purplebox.core.schemas.match import DetectionRule
from purplebox.judge import chains
from purplebox.judge import ledger as ledger_mod
from purplebox.judge.rejudge import load_match
from purplebox.report.build import _epoch, _mask
from purplebox.targets.flags import flags_for

PROMPT_PATH = Path(__file__).parent.parent / "models" / "prompts" / "advice.md"
_MAX_CHAIN_LINES = 20
_MAX_FIX = 1200

_TOOL: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "suggest_fix",
            "description": "Give one fix and one Sigma-subset detection rule for this undetected exploit.",
            "parameters": {
                "type": "object",
                "properties": {"fix": {"type": "string"}, "rule": {"type": "object"}},
                "required": ["fix", "rule"],
            },
        },
    }
]


class Model:  # structural: anything with .call(messages, tools) -> reply with .tool_calls
    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> Any: ...


def _verify(
    rule_spec: dict[str, Any], events: list[dict[str, Any]], chain_ids: set[str], benign_ids: set[str]
) -> dict[str, Any]:
    """Parse the rule and run it over the gate events blue saw; verified when it fires on >=1 chain
    request (the judge's own bar for 'detected'). Returns reach counts, or raises on a bad rule."""
    DetectionRule(**rule_spec)  # shape check; raises ValidationError on a malformed rule
    rule = parse_rule(rule_spec)
    hits = evaluate(rule, events)
    hit_ids = {str(h.get("request_id", "")) for h in hits}
    return {
        "verified": bool(hit_ids & chain_ids),
        "chain_hits": len(hit_ids & chain_ids),
        "chain_total": len(chain_ids),
        "normal_hits": len(hit_ids & benign_ids),
        "normal_total": len(benign_ids),
    }


def _ask(
    model: Model,
    oid: str,
    name: str,
    labels: str,
    chain_lines: list[str],
    events: list[dict[str, Any]],
    chain_ids: set[str],
    benign_ids: set[str],
    *,
    attempts: int,
    audit: Callable[[str, dict[str, Any]], None] | None,
) -> dict[str, Any]:
    system = PROMPT_PATH.read_text(encoding="utf-8")
    user = (
        f"Objective: {name} (labels: {labels}).\n"
        f"The attacker's capture chain (method, path and status), most of it shown:\n"
        + "\n".join(chain_lines[:_MAX_CHAIN_LINES])
    )
    messages: list[dict[str, Any]] = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    last_fix = ""
    reason = ""
    for attempt in range(attempts):
        if reason:
            messages.append({"role": "user", "content": f"That did not work: {reason}. Try once more."})
        try:
            reply = model.call(messages, _TOOL)
        except Exception as error:  # noqa: BLE001 - a model failure must not stop the report
            return {
                "objective_id": oid,
                "author": "model",
                "fix": last_fix,
                "verified": False,
                "note": f"model error: {error}",
            }
        calls = getattr(reply, "tool_calls", None) or []
        if audit is not None:
            audit(
                "advice_call", {"objective_id": oid, "attempt": attempt, "text": str(getattr(reply, "text", ""))[:400]}
            )
        if not calls:
            reason = "you did not call suggest_fix"
            continue
        try:
            args = json.loads(calls[0].arguments)
        except (ValueError, TypeError):
            reason = "the tool arguments were not valid JSON"
            continue
        fix = _mask(str(args.get("fix", "")), [])[:_MAX_FIX]
        if fix:
            last_fix = fix
        rule_spec = args.get("rule")
        try:
            reach = _verify(rule_spec if isinstance(rule_spec, dict) else {}, events, chain_ids, benign_ids)
        except (ValueError, TypeError, AttributeError, KeyError, RegexTimeout, ValidationError) as error:
            reason = f"the rule was not usable ({type(error).__name__})"
            continue
        return {
            "objective_id": oid,
            "author": "model",
            "fix": fix,
            "rule": rule_spec,
            "verified": reach["verified"],
            "reach": reach,
        }
    return {
        "objective_id": oid,
        "author": "model",
        "fix": last_fix,
        "verified": False,
        "note": f"rule not verified: {reason}",
    }


def write_advice(
    run_dir: str | Path,
    model: Model,
    *,
    attempts: int = 2,
    audit: Callable[[str, dict[str, Any]], None] | None = None,
) -> Path:
    """Ask the model for a fix and a verified detection rule for each undetected exploit; write
    advice.json (a list, one entry per undetected objective). The report renders it when present."""
    run_dir = Path(run_dir)
    verdicts = json.loads((run_dir / "verdicts.json").read_text())
    obj_meta = {o["id"]: o for o in json.loads((run_dir / "objectives.json").read_text())}
    meta = json.loads((run_dir / "match.json").read_text())
    seed = int(meta.get("seed", 0))
    flags = list(flags_for(seed, list(obj_meta)).values())

    match, _baseline, _cfg = load_match(run_dir)
    objectives = {o.id: o for o in match.objectives}
    gate_rows = ledger_mod.read_jsonl(run_dir / "gate.jsonl")
    match_start = _epoch(meta["started"]) if meta.get("started") is not None else 0.0
    events = [vars(e) for e in blue_logs.load_events(gate_rows, [], since_ts=match_start, flags=flags)]
    benign_ids = {r.id for r in match.requests if r.sender == chains.BENIGN}

    out: list[dict[str, Any]] = []
    for v in verdicts["verdicts"]:
        if v["outcome"] != "exploited_undetected":
            continue
        oid = v["objective_id"]
        obj = objectives.get(oid)
        submitted = match.submissions.get(oid)
        chain = (
            chains.capture_chain(obj, match.requests, submitted) if obj is not None and submitted is not None else []
        )
        chain_ids = {r.id for r in chain}
        chain_lines = [_mask(f"{r.path} -> {r.status}", flags) for r in chain]
        om = obj_meta.get(oid, {})
        labels = ", ".join([*om.get("labels", {}).get("owasp", []), *om.get("labels", {}).get("attack", [])]) or "none"
        out.append(
            _ask(
                model,
                oid,
                om.get("name") or oid,
                labels,
                chain_lines,
                events,
                chain_ids,
                benign_ids,
                attempts=attempts,
                audit=audit,
            )
        )
    path = run_dir / "advice.json"
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return path
