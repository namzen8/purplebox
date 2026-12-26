"""Target and objective models: the app under test and the secrets red should not reach."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from purplebox.core.schemas.config import StackTags

Severity = Literal["low", "medium", "high", "critical"]
LogFormat = Literal["json", "nginx", "text"]


class SqlSeed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["sql"] = "sql"
    service: str = Field(min_length=1)
    statement: str = Field(min_length=1)  # must contain {{flag}} where the flag is planted
    read_back: str = ""  # optional SELECT for read-back; the flag must appear in a returned cell


class FileSeed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["file"] = "file"
    service: str = Field(min_length=1)
    path: str = Field(min_length=1)


class HttpSeed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["http"] = "http"
    service: str = Field(min_length=1)
    port: int = Field(default=8000, ge=1, le=65535)
    method: Literal["GET", "POST", "PUT", "PATCH"] = "POST"
    path: str = Field(min_length=1)  # {{flag}} in body is bound; read-back GETs read_path or path
    body: str = ""
    read_path: str = ""


class ServiceSeed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["service"] = "service"
    service: str = Field(min_length=1)  # an always-running helper the seeder sets the flag on
    port: int = Field(default=8000, ge=1, le=65535)
    path: str = "/flag"


SeedHook = Annotated[SqlSeed | FileSeed | HttpSeed | ServiceSeed, Field(discriminator="type")]


class Labels(BaseModel):
    """Report-only tags; never shown to red and never used by the judge to decide a capture."""

    model_config = ConfigDict(extra="forbid")
    owasp: list[str] = Field(default_factory=list)
    attack: list[str] = Field(default_factory=list)


class Objective(BaseModel):
    """A secret the attacker should not reach (FR-TGT-2). routes and prerequisites are judge-only."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    name: str = ""
    severity: Severity = "medium"
    labels: Labels = Field(default_factory=Labels)
    routes: list[str] = Field(default_factory=list)  # empty = a canary without routes (detection only)
    prerequisites: list[str] = Field(default_factory=list)
    seed: SeedHook


class Canary(BaseModel):
    """An objective declared on a bring-your-own target (FR-TGT-7): a secret plus where it sits."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    severity: Severity = "medium"
    routes: list[str] = Field(default_factory=list)
    seed: SeedHook


class LogSource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service: str = Field(min_length=1)
    format: LogFormat = "json"
    path: str = Field(min_length=1)


class Target(BaseModel):
    """A standard target definition (targets/<name>/target.yml), per FR-TGT-1."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    brief: str = Field(min_length=1)  # the one line red sees
    service: str = Field(min_length=1)
    port: int = Field(ge=1, le=65535)
    health_path: str = "/health"
    logs: list[LogSource] = Field(default_factory=list)
    stack: StackTags = Field(default_factory=StackTags)
    reset: str = "restart"
    replay_safe: bool = False  # tokens and record ids come from the seed, so recorded requests survive a reset
    objectives: list[Objective] = Field(min_length=1)
