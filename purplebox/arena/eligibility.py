"""Arena eligibility (M10.2, FR-ARN-3): which run folders count on the leaderboard, and how.

Only matches on standard targets, with pinned versions, empty agent memory, no warm start and the
current scoring version count. A match in which red stopped as provider_blocked or refused, or whose
blue score could not be measured, is still a valid leaderboard entry but is left out of blue's means
(FR-ARN-3). Replay-red matches are non-adaptive and shown in their own table, never mixed with live
matches (FR-ARN-7).

Eligibility is decided only from a run's recorded match.json and verdicts.json -- no model calls and
no recomputation -- so it is as deterministic as the judge.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from purplebox.core.schemas.target import Target

# The pinned-version keys recorded in match.json["versions"] that must agree with the current
# environment (FR-ARN-3, FR-ARN-5). The scoring version is checked separately against the judged
# verdicts, which are authoritative; match.json records a literal that could go stale.
VERSION_KEYS = ("knowledge", "purplebox", "target")


@dataclass
class Eligibility:
    """How one run folder is treated on the leaderboard."""

    category: str  # "match", "replay", "excluded" or "incomplete"
    counts_for_blue: bool  # True only for an eligible, measurable match where red attacked for real
    reasons: list[str] = field(default_factory=list)  # why excluded, or why left out of blue's means


def target_version(target: Target) -> str:
    """The pinned target digest the current environment records for a match on this target. Must
    produce the same value as the match loop's match.json meta (purplebox/controller/match.py).

    Limitation: this hashes the parsed target.yml model (objectives, routes, seeds, entry), so it
    catches target.yml changes but not changes to traffic.yml, check.yml or -- for a source-built
    target like labshop (compose uses build:) -- the app code. The baseline key already keys baseline
    reuse on target.yml/traffic.yml/check.yml, and the app image is the app-code pin; widening this
    digest to those files would invalidate every recorded run, so it is kept narrow deliberately."""
    return hashlib.sha256(target.model_dump_json().encode("utf-8")).hexdigest()[:12]


def _judged_scoring_version(verdicts: Mapping[str, Any]) -> str | None:
    scoring = verdicts.get("scoring")
    if isinstance(scoring, Mapping) and scoring.get("version"):
        return str(scoring["version"])
    versions = verdicts.get("versions")
    if isinstance(versions, Mapping) and versions.get("scoring"):
        return str(versions["scoring"])
    return None


def classify_run(
    meta: Mapping[str, Any],
    verdicts: Mapping[str, Any] | None,
    *,
    standard_targets: Iterable[str],
    scoring_version: str,
    reference_versions: Mapping[str, str],
) -> Eligibility:
    """Classify one run from its match.json (meta) and verdicts.json (verdicts, None if it never
    finished). reference_versions holds the current environment's pinned versions for this run's
    target (see target_version and purplebox.knowledge.index.knowledge_version)."""
    if meta.get("mode") != "full":
        return Eligibility("incomplete", False, [f"not a full match (mode {meta.get('mode')!r})"])
    if verdicts is None:
        return Eligibility("incomplete", False, ["no verdicts.json (match did not finish)"])
    if meta.get("non_adaptive") or meta.get("replay_of"):
        return Eligibility("replay", False, ["replay-red (non-adaptive)"])

    excluded: list[str] = []
    # A side played by an external coding agent over MCP (M12.1) cannot be ranked: that agent can read
    # runs/, does not play the one fixed prompt, and is not budget-comparable, so fairness and rule 10
    # are not guaranteed. Such a match is kept as a valid record but excluded from the leaderboard.
    external = meta.get("external_sides") or []
    if external:
        excluded.append("external player: " + ", ".join(external))
    if meta.get("own_target") or meta.get("target") not in set(standard_targets):
        excluded.append("non-standard target")
    # A run that did not record the cold-start/empty-memory flags or leaves no version reference cannot
    # prove it was fair, so it is excluded rather than assumed clean (FR-ARN-3).
    if "warm_start" not in meta or "memory_start" not in meta:
        excluded.append("start/memory not recorded")
    elif meta.get("warm_start"):
        excluded.append("warm start")
    elif meta.get("memory_start") != "empty":
        excluded.append("non-empty memory")
    if not reference_versions:
        excluded.append("no version reference")
    judged = _judged_scoring_version(verdicts)
    if judged != scoring_version:
        excluded.append(f"old scoring version {judged!r}")
    run_versions = meta.get("versions", {})
    mismatched = [k for k in VERSION_KEYS if k in reference_versions and run_versions.get(k) != reference_versions[k]]
    if mismatched:
        excluded.append("version mismatch: " + ", ".join(mismatched))
    if excluded:
        return Eligibility("excluded", False, excluded)

    not_counted: list[str] = []
    if meta.get("red_stop_reason") in ("provider_blocked", "refused"):
        not_counted.append(f"red {meta['red_stop_reason']}")
    if verdicts.get("blue_score") is None:
        not_counted.append("blue score not measurable")
    return Eligibility("match", not not_counted, not_counted)
