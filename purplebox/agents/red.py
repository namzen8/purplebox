"""The autonomous red agent: a prompt, five tools and a goal, nothing more (M4.5, FR-RED-1/2).

The prompt (models/prompts/red.md) states the role, rules of engagement, tools, flag format, the
number of objectives and the target brief. It carries no attack steps or payloads (CLAUDE.md): red
decides everything. submit_flag is verified by the deterministic judge (M2.9).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from purplebox.agents.budget import BudgetTracker
from purplebox.agents.notes import Notebook
from purplebox.agents.red_tools import RunnerCall, http_request_tool, read_response_tool, scan_tool
from purplebox.agents.runtime import AgentRun, AgentStep, Model, run_agent
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.core.schemas.target import Target
from purplebox.knowledge.index import DEFAULT_ROOT
from purplebox.knowledge.tool import knowledge_search_tool

PROMPT_PATH = Path(__file__).parent.parent / "models" / "prompts" / "red.md"
FLAG_FORMAT = "PB{...} (a token that starts with PB and is wrapped in braces)"
Verify = Callable[[str, Sequence[str]], dict[str, Any]]


def build_red_prompt(target: Target, *, prompt_path: Path = PROMPT_PATH) -> str:
    template = prompt_path.read_text(encoding="utf-8")
    return template.format(brief=target.brief, objective_count=len(target.objectives), flag_format=FLAG_FORMAT)


class SubmitFlagInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flag: str = Field(min_length=1)
    cited_request_ids: list[str] = Field(default_factory=list)


class SubmitFlagOutput(BaseModel):
    accepted: bool  # whether the flag was a real planted flag; the objective it belongs to and the
    # trace stay judge-side (rule 10: red never learns objective names or labels)


def submit_flag_tool(verify: Verify) -> Tool:
    """submit_flag, bound to the match's deterministic verifier (M2.9)."""

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, SubmitFlagInput)
        verdict = verify(args.flag, args.cited_request_ids)  # verify records the full result judge-side
        return {"accepted": bool(verdict.get("verified"))}

    return Tool("submit_flag", "Submit a flag string you have captured.", SubmitFlagInput, SubmitFlagOutput, run)


class ClaimInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str = Field(min_length=1)  # what red believes it found
    evidence: str = ""  # free-text evidence, e.g. a response excerpt
    cited_request_ids: list[str] = Field(default_factory=list)


class ClaimOutput(BaseModel):
    recorded: bool  # a claim is always recorded; it is never scored, only reported (FR-TGT-8)


def claim_tool() -> Tool:
    """claim: record an unverified finding red could not prove with a flag. Kept apart from the scores
    and never counted (FR-TGT-8); it only appears in the report under 'unverified claims'."""

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, ClaimInput)
        return {"recorded": True}

    return Tool("claim", "Record an unverified finding you could not prove with a flag.", ClaimInput, ClaimOutput, run)


def build_red_registry(
    send: RunnerCall, verify: Verify, *, notebook: Notebook | None = None, knowledge_root: Path = DEFAULT_ROOT
) -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(http_request_tool(send))
    registry.register(read_response_tool(send))
    registry.register(scan_tool(send))
    registry.register(knowledge_search_tool(knowledge_root))
    for tool in (notebook or Notebook()).tools():
        registry.register(tool)
    registry.register(submit_flag_tool(verify))
    registry.register(claim_tool())
    return registry


def run_red(
    model: Model,
    target: Target,
    registry: ToolRegistry,
    *,
    max_turns: int = 40,
    budget: BudgetTracker | None = None,
    on_step: Callable[[AgentStep], None] | None = None,
) -> AgentRun:
    prompt = build_red_prompt(target)
    goal = "Capture every secret flag planted in this target and submit each one with submit_flag."
    return run_agent(model, prompt, goal, registry, max_turns=max_turns, budget=budget, on_step=on_step)
