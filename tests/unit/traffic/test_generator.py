"""Deterministic planning and per-session choices (M4.6)."""

from __future__ import annotations

from pathlib import Path

import yaml

from purplebox.core.schemas.traffic import TrafficProfile
from purplebox.traffic.generator import NAMES, check_variables, plan, session_variables

PROFILE = TrafficProfile.model_validate(yaml.safe_load(Path("targets/labshop/traffic.yml").read_text(encoding="utf-8")))


def test_plan_is_deterministic_for_a_seed() -> None:
    first = [s.name for s in plan(PROFILE, 7, 50)]
    again = [s.name for s in plan(PROFILE, 7, 50)]
    assert first == again
    assert plan(PROFILE, 8, 50) != first  # a different seed gives a different sequence


def test_weight_biases_the_mix() -> None:
    names = [s.name for s in plan(PROFILE, 1, 2000)]
    # browse has weight 3, admin weight 1, so browse appears clearly more often than admin.
    assert names.count("browse") > names.count("admin")


def test_session_variables_are_deterministic_and_seeded() -> None:
    session = next(s for s in PROFILE.sessions if s.name == "shop")
    one = session_variables(5, 3, session)
    two = session_variables(5, 3, session)
    assert one == two
    assert one["product_id"] in session.choices["product_id"]
    assert one["username"][:-12] in NAMES  # a benign name plus a 12-hex suffix
    # a different index gives a different identity
    assert session_variables(5, 4, session)["username"] != one["username"]


def test_check_identity_is_fresh_per_nonce() -> None:
    assert check_variables("a-1")["username"] != check_variables("a-2")["username"]
    assert check_variables("a-1") == check_variables("a-1")
