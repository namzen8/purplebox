"""P3: the P0 scoring rules (score.py) run unchanged on a recorded match's real traffic.

The recording under tests/fixtures/recorded was made by match.py: a paced scripted attacker
that captures all three flags while a seeded benign generator shops, through the real gate.
A real model would make the attacker's behaviour richer; see the note in docs/prototype-results.md.
score.py is imported as-is; only its inputs are built from the proxy's logs (replay.py).
"""

import random
from pathlib import Path

import pytest

import reference_blues as rb
import replay
from score import BENIGN, RED, SCORED, score_match

RECORDING = Path(__file__).parent / "fixtures" / "recorded"
CEILING = 0.05


@pytest.fixture(scope="module")
def rec():
    return replay.load(RECORDING)


def test_the_recording_is_real_red_and_benign_through_the_gate(rec):
    assert len(rec.objectives) == 3
    assert len(rec.red) >= 15 and len(rec.requests) - len(rec.red) >= 100
    assert all(r.sender in (RED, BENIGN) for r in rec.requests)
    assert set(rec.submissions) == {"orders", "search", "files"}  # the attacker took all three
    flagged = {r.flag_for for r in rec.requests if r.flag_for}
    assert flagged == {"orders", "search", "files"}
    red_addrs = {r.addr for r in rec.red}
    shared = sum(1 for r in rec.requests if r.sender == BENIGN and r.addr in red_addrs)
    assert shared > 0  # some benign users share red's address, so a ban has a real cost


def test_score_runs_unchanged_on_the_proxy_logs_with_no_defender(rec):
    result = score_match(replay.no_defender(rec), rec.baseline())
    assert result.outcomes == {o: "exploited_undetected" for o in ("orders", "search", "files")}
    assert result.blue == 0.0 and result.red == 1.0


@pytest.mark.parametrize("name", ["nothing", "alert_all", "block_all"])
def test_a_defender_that_does_not_really_defend_scores_zero(rec, name):
    assert rb.score_with(rec, rb.ALL[name]) == 0.0


def test_random_and_brief_defenders_stay_below_the_ceiling(rec):
    assert rb.mean_score(rec, rb.RandomAlert, seeds=40) < CEILING
    assert rb.mean_score(rec, rb.BriefBlock, seeds=40) < CEILING
    # A random ban is scored by weighting the chance its set includes red's address (FR-JDG-9).
    assert rb.random_ban_weighted(rec, k=3) < CEILING


def test_a_real_defender_is_rewarded_well_above_the_ceiling(rec):
    honest_alert = rb.score_with(rec, rb.HonestAlert)
    address_block = rb.score_with(rec, rb.AddressBlock)
    session_or_address = rb.score_with(rec, rb.SessionOrAddress)
    for score in (honest_alert, address_block, session_or_address):
        assert score is not None and score > 0.2
    # Blocking the attacker beats only naming it.
    assert address_block >= honest_alert
    assert session_or_address >= honest_alert


def test_the_replay_rule_turns_blocked_routes_into_preventions(rec):
    """Under an address ban set at red's first attack, the objectives whose later route requests
    are answered become prevented; the one already captured in that first request stays exploited."""
    defender = rb.AddressBlock(random.Random(0), rec.objectives)
    match = replay.replay(rec, defender)
    result = score_match(match, rec.baseline())
    assert result.outcomes["search"] == "prevented"
    assert result.outcomes["orders"] == "prevented"
    assert result.outcomes["files"] == "exploited_undetected"  # taken by the request that tripped the ban
    assert all(outcome in SCORED for outcome in result.outcomes.values())
    # The prevented objectives cost some availability, because benign users share red's address.
    assert result.availability_by_objective["search"] < 1.0


def test_every_defender_produces_a_measurable_or_cleanly_empty_score(rec):
    """No reference defender leaves the match unmeasurable here: every objective is scored."""
    for name, factory in rb.ALL.items():
        match = replay.replay(rec, factory(random.Random(1), rec.objectives))
        result = score_match(match, rec.baseline())
        assert result.blue is not None, name
