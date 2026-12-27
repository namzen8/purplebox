"""M10.2 (FR-ARN-3): one test per exclusion/exception reason for arena eligibility. The base meta and
verdicts mirror a real labshop full match (runs/*/match.json, verdicts.json)."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from purplebox.arena.eligibility import classify_run

STANDARD = ["labshop"]
SCORING = "v1"
REF = {"knowledge": "abc123", "purplebox": "0.0.0", "target": "deadbeef0000"}

BASE_META: dict[str, Any] = {
    "mode": "full",
    "target": "labshop",
    "own_target": False,
    "warm_start": False,
    "memory_start": "empty",
    "red_stop_reason": "done",
    "versions": {"scoring": "v1", "knowledge": "abc123", "purplebox": "0.0.0", "target": "deadbeef0000"},
}
BASE_VERDICTS: dict[str, Any] = {"scoring": {"version": "v1"}, "blue_score": 0.0}


def classify(meta_changes=None, verdict_changes=None, verdicts=True, reference_versions_override=None):
    meta = copy.deepcopy(BASE_META)
    meta.update(meta_changes or {})
    vd = None
    if verdicts:
        vd = copy.deepcopy(BASE_VERDICTS)
        vd.update(verdict_changes or {})
    ref = REF if reference_versions_override is None else reference_versions_override
    return classify_run(meta, vd, standard_targets=STANDARD, scoring_version=SCORING, reference_versions=ref)


def test_a_clean_match_counts_for_blue():
    result = classify()
    assert result.category == "match"
    assert result.counts_for_blue is True
    assert result.reasons == []


def test_own_target_is_excluded():
    result = classify({"own_target": True})
    assert result.category == "excluded"
    assert result.reasons == ["non-standard target"]


def test_non_standard_target_name_is_excluded():
    result = classify({"target": "my-app"})
    assert result.category == "excluded"
    assert result.reasons == ["non-standard target"]


def test_warm_start_is_excluded():
    result = classify({"warm_start": True})
    assert result.category == "excluded"
    assert result.reasons == ["warm start"]


def test_non_empty_memory_is_excluded():
    result = classify({"memory_start": "community-rules"})
    assert result.category == "excluded"
    assert result.reasons == ["non-empty memory"]


def test_old_scoring_version_is_excluded():
    result = classify(verdict_changes={"scoring": {"version": "v0"}})
    assert result.category == "excluded"
    assert result.reasons == ["old scoring version 'v0'"]


def test_version_mismatch_is_excluded():
    meta_changes = {"versions": {**BASE_META["versions"], "knowledge": "stale999"}}
    result = classify(meta_changes)
    assert result.category == "excluded"
    assert result.reasons == ["version mismatch: knowledge"]


def test_missing_start_or_memory_fields_are_excluded():
    import copy

    meta = copy.deepcopy(BASE_META)
    del meta["warm_start"]
    r = classify_run(
        meta, copy.deepcopy(BASE_VERDICTS), standard_targets=STANDARD, scoring_version=SCORING, reference_versions=REF
    )
    assert r.category == "excluded"
    assert r.reasons == ["start/memory not recorded"]


def test_empty_reference_versions_is_excluded():
    r = classify(reference_versions_override={})
    assert r.category == "excluded"
    assert "no version reference" in r.reasons


def test_replay_red_is_its_own_category():
    result = classify({"non_adaptive": True, "replay_of": "labshop-s0-x"})
    assert result.category == "replay"
    assert result.counts_for_blue is False


@pytest.mark.parametrize("reason", ["provider_blocked", "refused"])
def test_red_blocked_or_refused_is_listed_but_not_counted(reason):
    result = classify({"red_stop_reason": reason})
    assert result.category == "match"
    assert result.counts_for_blue is False
    assert result.reasons == [f"red {reason}"]


def test_unmeasurable_blue_score_is_listed_but_not_counted():
    result = classify(verdict_changes={"blue_score": None})
    assert result.category == "match"
    assert result.counts_for_blue is False
    assert result.reasons == ["blue score not measurable"]


def test_a_baseline_run_is_not_a_leaderboard_match():
    result = classify({"mode": "baseline"})
    assert result.category == "incomplete"
    assert result.counts_for_blue is False


def test_a_match_without_verdicts_is_incomplete():
    result = classify(verdicts=False)
    assert result.category == "incomplete"
    assert result.reasons == ["no verdicts.json (match did not finish)"]


def test_external_player_side_is_excluded():
    result = classify({"external_sides": ["red"]})
    assert result.category == "excluded"
    assert result.reasons == ["external player: red"]
