"""Benign traffic and the normal-user check, declared per target (FR-TRF, M4.6).

traffic.yml gives a seeded set of session templates that behave like normal users; check.yml gives
one workflow that is run on a fixed schedule to say whether the app still works for a normal user.
A step may save fields from a JSON response into session variables and reference them (and a saved
token, for auth) in later steps, so a flow like register -> log in -> order -> read the order back
works. The generator fills a few engine variables (a benign {username}, {password}, {nonce}) and any
per-session {choice} the template declares, so the seed changes what benign users do, not only the
order they do it in.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Method = Literal["GET", "POST", "PUT", "DELETE", "PATCH"]


def _site_relative(path: str) -> str:
    # A step must address the target by a site-relative path; an absolute URL would let httpx leave
    # base_url, and a protocol-relative "//host" would reach another host entirely.
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("path must be a site-relative path that starts with a single '/'")
    return path


class TrafficStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: Method = "GET"
    path: str = Field(min_length=1)  # may contain {var} placeholders filled from session variables
    body: dict[str, Any] | None = None
    auth: bool = False  # send Authorization: Bearer <the session's saved token>
    save: dict[str, str] = Field(default_factory=dict)  # variable name -> response field to store under it

    _check_path = field_validator("path")(staticmethod(_site_relative))


class SessionTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1)
    weight: int = Field(default=1, ge=1)  # how often this session is chosen relative to the others
    choices: dict[str, list[Any]] = Field(default_factory=dict)  # per-session seeded picks, e.g. a product id
    steps: list[TrafficStep] = Field(min_length=1)


class TrafficProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sessions: list[SessionTemplate] = Field(min_length=1)


class CheckStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: Method = "GET"
    path: str = Field(min_length=1)
    body: dict[str, Any] | None = None
    auth: bool = False
    expect_status: int = Field(default=200, ge=100, le=599)
    expect_contains: str = ""  # a substring (with {var} filled) the response body must contain, if set
    save: dict[str, str] = Field(default_factory=dict)

    _check_path = field_validator("path")(staticmethod(_site_relative))


class CheckWorkflow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    steps: list[CheckStep] = Field(min_length=1)


class CheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    passed: bool
    detail: str


class SessionRecord(BaseModel):
    """What the traffic generator adds to the judge-only record: whether a benign session reached its
    end, or the result of a normal-user check run (FR-TRF-3). The request ids let the judge join a
    session to the gate's own log lines."""

    model_config = ConfigDict(extra="forbid")
    ts: float
    kind: Literal["session_start", "session_end", "check"]
    name: str = ""
    index: int = -1
    completed: bool = False
    request_ids: list[str] = Field(default_factory=list)
    nonce: str = ""
    passed: bool = False
    detail: str = ""
