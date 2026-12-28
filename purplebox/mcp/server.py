"""The MCP stdio server that lets a coding agent play one side of a live match (M12.1b).

It runs inside the controller container (so the gate/runner tokens never leave it) and is reached from
the host with 'docker compose exec -T controller python -m purplebox.mcp --role red|blue'. It advertises
exactly that side's tools -- derived from the role's own registry schemas, so listing works even with no
match running -- and forwards each tool call and the role brief to the match child over the container-local
unix socket (transport.py). Every call therefore runs through the match's registry, allowlist and budgets;
the server adds no tool of its own.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import anyio
import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from purplebox.agents.tools import ToolRegistry
from purplebox.mcp.transport import SocketClient

_SOCKETS = {"red": "/tmp/purplebox-red.sock", "blue": "/tmp/purplebox-blue.sock"}  # noqa: S108 - short AF_UNIX paths
_KNOWLEDGE = Path("knowledge")


def _role_registry(role: str) -> ToolRegistry:
    """Build the role's registry with inert callables, purely to read its tool schemas. No match is
    needed and nothing is sent: the schemas are the same ones the match child serves."""
    if role == "red":
        from purplebox.agents.red import build_red_registry

        return build_red_registry(lambda body: {}, lambda flag, cited: {}, knowledge_root=_KNOWLEDGE)
    from purplebox.agents.blue import build_blue_registry
    from purplebox.agents.blue_tools import AlertLog
    from purplebox.blue.logs import LogSource
    from purplebox.blue.rules import RuleBook

    source = LogSource("/dev/null", "/dev/null", match_start=0.0)
    alerts = AlertLog("/dev/null", "")  # constructed only; never written during schema extraction
    return build_blue_registry(source, RuleBook(), alerts, lambda body: {}, "", knowledge_root=_KNOWLEDGE)


def role_tools(role: str) -> list[types.Tool]:
    """Exactly this side's tools, as MCP Tool objects, translated from the registry's JSON schemas."""
    tools: list[types.Tool] = []
    for spec in _role_registry(role).schema():
        fn = spec["function"]
        tools.append(types.Tool(name=fn["name"], description=fn.get("description", ""), input_schema=fn["parameters"]))
    return tools


def build_server(role: str) -> Server:
    if role not in _SOCKETS:
        raise ValueError(f"role must be 'red' or 'blue', not {role!r}")
    socket_path = _SOCKETS[role]

    async def on_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=role_tools(role))

    async def on_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        arguments = json.dumps(params.arguments or {})

        def _call() -> dict[str, Any]:
            client = SocketClient(socket_path)
            try:
                return client.call(params.name, arguments)
            finally:
                client.close()

        try:
            response = await anyio.to_thread.run_sync(_call)
        except (FileNotFoundError, ConnectionError, OSError):
            return _error("no match is running; start a match with this side set to external, then retry")
        if "error" in response:  # match over, or a transport error
            return _error(str(response["error"]))
        result = response.get("result", {})
        failed = isinstance(result, dict) and "error" in result  # the tool itself rejected the call
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(result))], is_error=failed)

    async def on_list_prompts(ctx: Any, params: Any) -> types.ListPromptsResult:
        return types.ListPromptsResult(
            prompts=[types.Prompt(name="brief", description=f"The {role} role brief for the running match.")]
        )

    async def on_get_prompt(ctx: Any, params: types.GetPromptRequestParams) -> types.GetPromptResult:
        def _prompt() -> str:
            client = SocketClient(socket_path)
            try:
                return client.prompt()
            finally:
                client.close()

        try:
            text = await anyio.to_thread.run_sync(_prompt)
        except (FileNotFoundError, ConnectionError, OSError):
            text = "No match is running; start one with this side set to external, then re-fetch this prompt."
        return types.GetPromptResult(
            messages=[types.PromptMessage(role="user", content=types.TextContent(type="text", text=text))]
        )

    return Server(
        f"purplebox-{role}",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        on_list_prompts=on_list_prompts,
        on_get_prompt=on_get_prompt,
    )


def _error(message: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=message)], is_error=True)


async def serve(role: str) -> None:
    server = build_server(role)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())
