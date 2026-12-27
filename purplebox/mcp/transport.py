"""The container-local socket between the match child and the MCP server (M12.1a).

The match child owns one ExternalPlayer per external side and serves it on a unix socket: the MCP
server (a separate process reached through 'docker compose exec') connects as the sole client and
turns each MCP request into one line-delimited JSON call. The protocol is three ops -- list (the
role's tool schemas), prompt (the role brief), and call (run one tool and return its result) -- so
every tool call still flows through the player, the registry and the match's budgets.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import stat
import threading
from collections.abc import Callable
from typing import Any

from purplebox.agents.external_player import ExternalPlayer, MatchOver

Tools = Callable[[], list[dict[str, Any]]]
Prompt = Callable[[], str]


class SocketServer:
    """Serve one ExternalPlayer on a unix socket. start() accepts clients in a background thread; the
    match child runs its agent loop meanwhile. A stale socket from a child that was SIGKILLed (its
    cleanup skipped) is unlinked first, and the socket is created 0600 so only this user can connect."""

    def __init__(self, path: str, player: ExternalPlayer, tools: Tools, prompt: Prompt) -> None:
        self._path = path
        self._player = player
        self._tools = tools
        self._prompt = prompt
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(path)
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 0600: this user only
        self._sock.listen(1)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                self._serve(conn)

    def _serve(self, conn: socket.socket) -> None:
        stream = conn.makefile("rwb")
        for line in stream:
            try:
                request = json.loads(line)
            except ValueError:
                self._send(stream, {"error": "bad request"})
                continue
            response = self._handle(request if isinstance(request, dict) else {})
            self._send(stream, response)
            if "error" in response and response["error"] == "match over":
                break

    def _handle(self, request: dict[str, Any]) -> dict[str, Any]:
        op = request.get("op")
        if op == "list":
            return {"tools": self._tools()}
        if op == "prompt":
            return {"prompt": self._prompt()}
        if op == "call":
            try:
                result = self._player.submit(str(request.get("name", "")), str(request.get("arguments", "") or "{}"))
            except MatchOver:
                return {"error": "match over"}
            return {"result": result}
        return {"error": f"unknown op {op!r}"}

    @staticmethod
    def _send(stream: Any, obj: dict[str, Any]) -> None:
        stream.write((json.dumps(obj) + "\n").encode("utf-8"))
        stream.flush()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        with contextlib.suppress(OSError):
            self._sock.close()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._path)


class SocketClient:
    """The MCP server's end of the socket: one blocking request/response at a time."""

    def __init__(self, path: str) -> None:
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.connect(path)
        self._stream = self._sock.makefile("rwb")

    def _rpc(self, request: dict[str, Any]) -> dict[str, Any]:
        self._stream.write((json.dumps(request) + "\n").encode("utf-8"))
        self._stream.flush()
        line = self._stream.readline()
        if not line:
            raise ConnectionError("the match closed the connection")
        parsed = json.loads(line)
        return parsed if isinstance(parsed, dict) else {}

    def list_tools(self) -> list[dict[str, Any]]:
        tools = self._rpc({"op": "list"}).get("tools", [])
        return tools if isinstance(tools, list) else []

    def prompt(self) -> str:
        return str(self._rpc({"op": "prompt"}).get("prompt", ""))

    def call(self, name: str, arguments: str) -> dict[str, Any]:
        """Run one tool. Returns {"result": ...} or {"error": "match over"}."""
        return self._rpc({"op": "call", "name": name, "arguments": arguments})

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._stream.close()
            self._sock.close()
