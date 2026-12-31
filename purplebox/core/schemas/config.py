"""Configuration models: which models play, their budgets, and the runner's limits."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

HARD_MAX_RPS = 50  # FR-RUN-2: config can never raise the cap past this


class StackTags(BaseModel):
    model_config = ConfigDict(extra="forbid")

    language: str | None = None
    framework: str | None = None
    api: str | None = None


class ModelConfig(BaseModel):
    """A model to play a role, with the settings a result must record (FR-ARN-5)."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    seed: int | None = None


class ModelPair(BaseModel):
    model_config = ConfigDict(extra="forbid")

    red: ModelConfig
    blue: ModelConfig | None = None  # None for a baseline run


class Budgets(BaseModel):
    """Per-agent, per-match limits. None means unbounded for that dimension (FR-AGT-3)."""

    model_config = ConfigDict(extra="forbid")

    minutes_per_side: float = Field(default=30.0, gt=0, le=600)
    max_usd: float = Field(default=3.0, gt=0, le=1000)
    max_turns: int = Field(default=40, ge=1)
    max_tool_calls: int = Field(default=200, ge=1)
    max_tokens: int = Field(default=400_000, ge=1)
    llm_call_timeout_s: float = Field(default=120.0, gt=0, le=3600)
    """Hard timeout for one model call. A provider that stops responding ends the call (and the
    agent's turn) instead of hanging the whole match and holding the match lock (robustness)."""


class RunnerConfig(BaseModel):
    """The runner's global rate cap. It cannot be disabled or raised past the hard max."""

    model_config = ConfigDict(extra="forbid")

    rate_limit_rps: int = Field(default=10, ge=1, le=HARD_MAX_RPS)


class Config(BaseModel):
    """The global settings a match runs under."""

    model_config = ConfigDict(extra="forbid")

    models: ModelPair
    budgets: Budgets = Field(default_factory=Budgets)
    runner: RunnerConfig = Field(default_factory=RunnerConfig)
