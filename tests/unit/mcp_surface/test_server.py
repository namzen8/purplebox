"""M12.1b: an MCP client plays red end to end -- it lists exactly red's tools, reads the brief, and a
tool call travels through the server, the socket and the live agent loop and comes back. In-process
(no Docker): the socket is backed by a real red registry whose runner send is stubbed.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
from pathlib import Path

import anyio
import pytest
from mcp import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

from purplebox.agents.external_player import ExternalPlayer
from purplebox.agents.red import build_red_registry
from purplebox.agents.runtime import run_agent
from purplebox.mcp.server import _SOCKETS, build_server


@pytest.fixture
def red_socket():
    # server.py hardcodes the red socket path; this test drives that exact path and cleans it up.
    path = _SOCKETS["red"]
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    yield path
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


async def test_mcp_client_lists_red_tools_and_plays_one_call(red_socket) -> None:
    from purplebox.mcp.transport import SocketServer

    registry = build_red_registry(
        lambda body: {"status": 200, "request_id": "r1", "body": "ok"},
        lambda flag, cited: {"verified": False},
        knowledge_root=Path("knowledge"),
    )
    player = ExternalPlayer(deadline=lambda: 5.0)
    socket_server = SocketServer(red_socket, player, registry.schema, lambda: "You are red. Capture the flags.")
    socket_server.start()

    def go() -> None:
        try:
            run_agent(player, "sys", "goal", registry, on_step=player.deliver, max_turns=10)
        finally:
            player.close()

    thread = threading.Thread(target=go, daemon=True)
    thread.start()

    try:
        async with (
            create_client_server_memory_streams() as ((c_read, c_write), (s_read, s_write)),
            anyio.create_task_group() as tg,
        ):
            server = build_server("red")
            tg.start_soon(lambda: server.run(s_read, s_write, server.create_initialization_options()))
            async with ClientSession(c_read, c_write) as session:
                await session.initialize()
                listed = await session.list_tools()
                names = sorted(t.name for t in listed.tools)
                assert names == sorted(
                    [
                        "http_request",
                        "read_response",
                        "knowledge_search",
                        "note_write",
                        "note_read",
                        "submit_flag",
                        "claim",
                    ]
                )
                brief = await session.get_prompt("brief")
                assert "red" in brief.messages[0].content.text.lower()
                result = await session.call_tool("http_request", {"method": "GET", "url": "http://gate/"})
                assert result.is_error is False
                assert json.loads(result.content[0].text)["status"] == 200
            tg.cancel_scope.cancel()
    finally:
        player.close()
        socket_server.stop()
        thread.join(timeout=5)
