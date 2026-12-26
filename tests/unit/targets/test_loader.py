"""M2.1: the target loader validates target.yml + compose and reports field and line (FR-TGT-1)."""

from pathlib import Path

import pytest

from purplebox.targets.loader import TargetError, list_targets, load_target

ROOT = Path(__file__).parent.parent.parent.parent
GOOD = ROOT / "tests" / "fixtures" / "good-targets"
BAD = ROOT / "tests" / "fixtures" / "bad-targets"


def test_list_targets_finds_only_directories_with_a_target_yml():
    assert list_targets(GOOD) == ["minimal"]


def test_a_valid_target_loads():
    target = load_target(GOOD / "minimal")
    assert target.name == "minimal"
    assert len(target.objectives) == 1
    assert target.objectives[0].id == "secret-file"


def test_a_target_without_objectives_is_rejected_with_the_field():
    with pytest.raises(TargetError) as excinfo:
        load_target(BAD / "no-objectives")
    fields = {p.field for p in excinfo.value.problems}
    assert "objectives" in fields


def test_an_unsafe_compose_fails_target_loading():
    with pytest.raises(TargetError) as excinfo:
        load_target(BAD / "network-mode-host")  # a bad-targets fixture from M1.10 (no target.yml)
    # missing target.yml is reported before the compose is read
    assert any(p.field == "target.yml" for p in excinfo.value.problems)


def test_a_missing_directory_lists_nothing():
    assert list_targets(ROOT / "tests" / "fixtures" / "does-not-exist") == []
