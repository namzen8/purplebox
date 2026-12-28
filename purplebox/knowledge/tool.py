"""The knowledge_search tool, for both agents (M4.4).

It wraps the offline index; no network, no model call. Results are reference descriptions only.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from purplebox.agents.tools import Tool
from purplebox.knowledge.index import DEFAULT_ROOT, search_results


class KnowledgeSearchInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1)
    limit: int = Field(default=5, ge=1, le=20)


class KnowledgeSearchOutput(BaseModel):
    model_config = ConfigDict(extra="allow")


def knowledge_search_tool(root: Path = DEFAULT_ROOT) -> Tool:
    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, KnowledgeSearchInput)
        return {"results": search_results(args.query, root, args.limit)}

    return Tool(
        "knowledge_search",
        "Search the offline reference notes (OWASP, ATT&CK) for a topic and read short descriptions.",
        KnowledgeSearchInput,
        KnowledgeSearchOutput,
        run,
    )
