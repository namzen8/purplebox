"""Red's cross-segment chain memory for the planner/worker mode (Phase 5, PURPLEBOX_RED_MULTI).

The harness derives this from the steps red has taken so far -- deduplicated requests, flag
submissions and the worker's own notes -- so the planner sees a compact picture of what red already
tried without re-reading the whole message history. It holds only what red itself observed through
its own tools (CLAUDE.md rules 8 and 10): the methods, paths and status codes it saw, never a
response body, an objective name, or who-sent-what from the judge-only ledger.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class RedRequestMemory(BaseModel):
    """One distinct request red made, folded over every repeat of it."""

    model_config = ConfigDict(extra="forbid")

    method: str
    path: str
    count: int = 1
    last_status: int | None = None
    last_request_id: str | None = None


class RedMemory(BaseModel):
    """What red has tried and found so far, handed to the planner between worker segments."""

    model_config = ConfigDict(extra="forbid")

    tasks: list[str] = Field(default_factory=list)  # tasks the planner has assigned, in order
    requests: list[RedRequestMemory] = Field(default_factory=list)
    submitted: list[str] = Field(default_factory=list)  # flags submitted and accepted by the verifier
    rejected: list[str] = Field(default_factory=list)  # flags submitted and rejected
    notes: list[str] = Field(default_factory=list)  # the worker's own notes (from its notebook)
    reports: list[str] = Field(default_factory=list)  # each worker segment's closing summary of what it found
