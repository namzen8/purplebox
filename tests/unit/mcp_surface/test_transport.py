"""M12.1a: the match-child socket serves the external player end to end -- list, prompt, call, and a
clean match-over once the agent loop stops -- so the MCP server's calls run through the real budgets."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import threading

import pytest
from pydantic import BaseModel, ConfigDict

from purplebox.agents.external_player import ExternalPlayer
from purplebox.agents.runtime import run_agent
from purplebox.agents.tools import Tool, ToolRegistry
from purplebox.mcp.transport import SocketClient, SocketServer


class EchoIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    x: int


class EchoOut(BaseModel):
    model_config = ConfigDict(extra="allow")


def _registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(Tool("echo", "Echo x back.", EchoIn, EchoOut, lambda a: {"got": a.x}))
    return registry


@pytest.fixture
def sock_path() -> str:
    # AF_UNIX paths are capped near 104 chars, shorter than pytest's tmp_path, so the socket lives in
    # /tmp (as it will in the controller container); it is unlinked after the test.
    path = f"/tmp/pb-test-{os.getpid()}-{secrets.token_hex(3)}.sock"  # noqa: S108 - short path AF_UNIX needs
    yield path
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


def test_socket_serves_list_prompt_call_then_match_over(sock_path: str) -> None:
    registry = _registry()
    player = ExternalPlayer(deadline=lambda: 5.0)
    server = SocketServer(sock_path, player, tools=registry.schema, prompt=lambda: "play red")
    server.start()

    out = []

    def go() -> None:
        try:
            out.append(run_agent(player, "sys", "goal", registry, on_step=player.deliver, max_turns=1))
        finally:
            player.close()

    thread = threading.Thread(target=go, daemon=True)
    thread.start()

    client = SocketClient(sock_path)
    try:
        names = [t["function"]["name"] for t in client.list_tools()]
        assert names == ["echo"]  # exactly the registry's tools
        assert client.prompt() == "play red"
        assert client.call("echo", json.dumps({"x": 42})) == {"result": {"got": 42}}
        # max_turns=1: the loop is spent, so the next call comes back as match over, not a hang
        assert client.call("echo", json.dumps({"x": 43})) == {"error": "match over"}
    finally:
        client.close()
        thread.join(timeout=5)
        server.stop()
    assert not thread.is_alive()
