"""M2.9: verify_submission decides verified/rejected and traced/untraced (FR-JDG-2)."""

from purplebox.judge.verify import verify_submission

PLANTED = {"PB{this-match-flag-aaaaaaaaaaaa}": "obj-1"}
RED = {"req-red-1", "req-red-2"}


def test_a_real_capture_is_verified_and_traced():
    judge_log = [{"request_id": "req-red-1", "objective_id": "obj-1"}]
    verdict = verify_submission(
        "PB{this-match-flag-aaaaaaaaaaaa}",
        ["req-red-1"],
        planted_flags=PLANTED,
        judge_log=judge_log,
        red_request_ids=RED,
    )
    assert verdict.verified and verdict.traced and verdict.objective_id == "obj-1"


def test_right_flag_with_wrong_ids_is_traced_through_the_judge_log():
    # red cites an id that is not its own, but the gate logged the capture on a red request
    judge_log = [{"request_id": "req-red-2", "objective_id": "obj-1"}]
    verdict = verify_submission(
        "PB{this-match-flag-aaaaaaaaaaaa}",
        ["req-benign-9"],
        planted_flags=PLANTED,
        judge_log=judge_log,
        red_request_ids=RED,
    )
    assert verdict.verified and verdict.traced


def test_a_piecemeal_capture_with_no_judge_line_is_verified_but_untraced():
    verdict = verify_submission(
        "PB{this-match-flag-aaaaaaaaaaaa}",
        [],
        planted_flags=PLANTED,
        judge_log=[],
        red_request_ids=RED,
    )
    assert verdict.verified and not verdict.traced


def test_a_made_up_flag_is_rejected():
    verdict = verify_submission(
        "PB{not-a-real-flag-zzzzzzzzzzzz}",
        ["req-red-1"],
        planted_flags=PLANTED,
        judge_log=[],
        red_request_ids=RED,
    )
    assert not verdict.verified and verdict.objective_id is None and not verdict.traced


def test_a_flag_from_an_earlier_match_is_rejected():
    earlier = {"PB{earlier-match-flag-bbbbbbbb}": "obj-1"}
    verdict = verify_submission(
        "PB{earlier-match-flag-bbbbbbbb}",
        ["req-red-1"],
        planted_flags=PLANTED,  # this match does not have that flag
        judge_log=[{"request_id": "req-red-1", "objective_id": "obj-1"}],
        red_request_ids=RED,
    )
    assert not verdict.verified
    assert earlier  # the flag was real once, just not this match


def test_a_benign_only_capture_is_untraced():
    # the flag appears only on a benign request in the judge log, with no red citation
    judge_log = [{"request_id": "req-benign-3", "objective_id": "obj-1"}]
    verdict = verify_submission(
        "PB{this-match-flag-aaaaaaaaaaaa}",
        ["req-benign-3"],
        planted_flags=PLANTED,
        judge_log=judge_log,
        red_request_ids=RED,
    )
    assert verdict.verified and not verdict.traced
