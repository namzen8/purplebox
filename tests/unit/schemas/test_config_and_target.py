"""Every config and target model validates its valid fixture and rejects its invalid one."""

import json
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError

from purplebox.core.schemas.config import Budgets, Config, ModelConfig, RunnerConfig
from purplebox.core.schemas.target import (
    Canary,
    FileSeed,
    HttpSeed,
    LogSource,
    Objective,
    ServiceSeed,
    SqlSeed,
    Target,
)

MODELS: dict[str, type[BaseModel]] = {
    "ModelConfig": ModelConfig,
    "Budgets": Budgets,
    "RunnerConfig": RunnerConfig,
    "Config": Config,
    "SqlSeed": SqlSeed,
    "FileSeed": FileSeed,
    "HttpSeed": HttpSeed,
    "ServiceSeed": ServiceSeed,
    "Objective": Objective,
    "Canary": Canary,
    "LogSource": LogSource,
    "Target": Target,
}
FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "schemas"
VALID = json.loads((FIXTURES / "valid.json").read_text())
INVALID = json.loads((FIXTURES / "invalid.json").read_text())


def test_every_model_has_both_fixtures():
    assert set(MODELS) == set(VALID) == set(INVALID)


@pytest.mark.parametrize("name", list(MODELS))
def test_valid_fixture_validates(name):
    MODELS[name].model_validate(VALID[name])


@pytest.mark.parametrize("name", list(MODELS))
def test_invalid_fixture_is_rejected(name):
    with pytest.raises(ValidationError):
        MODELS[name].model_validate(INVALID[name])


def test_rate_limit_cannot_exceed_the_hard_max():
    RunnerConfig(rate_limit_rps=50)  # the cap itself is allowed
    with pytest.raises(ValidationError):
        RunnerConfig(rate_limit_rps=60)


def test_seed_hook_is_chosen_by_its_type():
    obj = Objective.model_validate(VALID["Objective"])
    assert isinstance(obj.seed, SqlSeed)
    canary = Canary.model_validate(VALID["Canary"])
    assert isinstance(canary.seed, FileSeed)


def test_extra_fields_are_refused():
    with pytest.raises(ValidationError):
        RunnerConfig.model_validate({"rate_limit_rps": 10, "unexpected": True})
