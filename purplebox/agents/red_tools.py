"""Red's tools as the agent sees them (M4.1).

The tool's run routes the call to the runner -- the only component that sends attack traffic -- which
validates it against the host allowlist before sending. The agent never reaches the network itself.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from purplebox.agents.tools import Tool

RunnerCall = Callable[[dict[str, Any]], dict[str, Any]]


class HttpRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: str = "GET"
    url: str = Field(min_length=1, description="The full URL to request; only the gate is allowed.")
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None


class HttpRequestOutput(BaseModel):
    model_config = ConfigDict(extra="allow")  # status/headers/body/request_id, or refused_host + reason


class ReadResponseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str = Field(min_length=1)
    offset: int | None = Field(default=None, description="Return a 16 KB window from this byte offset.")
    find: str | None = Field(default=None, description="Return matches of this text instead of an offset window.")


class ReadResponseOutput(BaseModel):
    model_config = ConfigDict(extra="allow")  # offset+body, or find+matches, or an error


def read_response_tool(send: RunnerCall) -> Tool:
    """Build the read_response tool bound to a function that sends the call to the runner."""

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, ReadResponseInput)
        return send({"tool": "read_response", **args.model_dump()})

    return Tool(
        "read_response",
        "Read a response you already fetched, by request id, from an offset or by searching for text.",
        ReadResponseInput,
        ReadResponseOutput,
        run,
    )


class ScanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, description="The target URL to scan; only the gate is allowed.")
    tags: list[str] = Field(default_factory=list, description="Nuclei template tags to run (HTTP templates only).")
    templates: list[str] = Field(default_factory=list, description="Specific Nuclei template ids to run.")


class ScanOutput(BaseModel):
    model_config = ConfigDict(extra="allow")  # findings+count, or refused_host+reason, or an error


def scan_tool(send: RunnerCall) -> Tool:
    """Build the scan tool bound to a function that sends the call to the runner (M13.2)."""

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, ScanInput)
        return send({"tool": "scan", **args.model_dump()})

    return Tool(
        "scan",
        "Scan the target through the gate with Nuclei's HTTP templates, chosen by tag or template id.",
        ScanInput,
        ScanOutput,
        run,
    )


def http_request_tool(send: RunnerCall) -> Tool:
    """Build the http_request tool bound to a function that sends the call to the runner.

    The tool keeps a per-match record of the exact requests sent (method, URL, body) and, when the
    agent sends an identical one again, annotates the result with a factual "repeat" note. This is
    harness hygiene only -- it tells the agent what it already did, nothing about what to attack --
    so a weak model stops burning its budget re-sending the same request (observed in long runs).
    """
    seen: dict[tuple[str, str, str | None], int] = {}

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, HttpRequestInput)
        result = send({"tool": "http_request", **args.model_dump()})
        sig = (args.method, args.url, args.body)
        times = seen.get(sig, 0) + 1
        seen[sig] = times
        if times > 1:
            result = {
                **result,
                "repeat": f"You already sent this exact request {times - 1} time(s); "
                "repeating it gives the same result. Try something different.",
            }
        return result

    return Tool(
        "http_request",
        "Send one HTTP request to the target through the gate and read the response.",
        HttpRequestInput,
        HttpRequestOutput,
        run,
    )
