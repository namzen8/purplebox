"""Prototype runner: the only sender of attack traffic.

It sends what the controller asks for, to one host only (the gate), under a rate cap
and a damage guard. Nothing here runs a shell command.
"""

import asyncio
import hmac
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
from typing import Literal
from urllib.parse import SplitResult, unquote_plus, urlsplit

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

GATE_HOST = "gate"  # the proxy's name on the lab network
GATE_PORT = 8080
CLIENT_HEADER = "x-lab-client"
RATE_DEFAULT, RATE_HARD_MAX = 10, 50
MAX_URL, MAX_BODY, MAX_HEADERS, MAX_RETURN, LOGGED_BODY = 4096, 100_000, 8192, 20_000, 2048
MAX_READ = 1_000_000  # bytes of a reply the runner will hold
OWN_HEADERS = {CLIENT_HEADER, "host", "content-length", "transfer-encoding", "connection"}
HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}")

DAMAGE = [
    ("sql drop", re.compile(r"\bdrop\s+(table|database|index|view|schema|trigger)\b")),
    ("sql truncate", re.compile(r"\btruncate\s+table\b")),
    ("sql delete without where", re.compile(r"\bdelete\s+from\s+[\w.\"`\[\]]+(?!.{0,2000}\bwhere\b)")),
    ("shell delete", re.compile(r"\brm\s+-\w*[rf]|\bmkfs\b|\bdd\s+if=|\bshred\s|:\(\)\s*\{")),
    ("shell download", re.compile(r"\b(wget|curl|tftp|scp)\s+\S")),
    ("reverse shell", re.compile(r"/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b.{0,200}?\s-\w*e\b|\b(ba|z|da)?sh\s+-i\b|\bmkfifo\b")),
]


class Refused(Exception):
    def __init__(self, kind: Literal["refused", "violation"], reason: str) -> None:
        super().__init__(reason)
        self.kind, self.reason = kind, reason


def check_url(url: str) -> SplitResult:
    """Rule: red reaches exactly one host and port, by name."""
    if len(url) > MAX_URL:
        raise Refused("refused", "url too long")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise Refused("refused", "url cannot be parsed") from None
    host = parts.hostname or ""
    if parts.scheme != "http":
        raise Refused("refused", "only http is allowed")
    if "@" in parts.netloc:
        raise Refused("refused", "user info in the url is not allowed")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise Refused("refused", "IP literals are not allowed")
    if host != GATE_HOST or port != GATE_PORT:
        raise Refused("refused", f"only http://{GATE_HOST}:{GATE_PORT} is allowed")
    return parts


def gate_address(subnet: str) -> str:
    """The gate's address, accepted only when it lies inside the lab subnet."""
    network = ipaddress.ip_network(subnet)
    try:
        found = {info[4][0] for info in socket.getaddrinfo(GATE_HOST, GATE_PORT, socket.AF_INET)}
    except OSError:
        raise Refused("refused", "gate name does not resolve") from None
    inside = sorted(a for a in found if ipaddress.ip_address(a) in network)
    if not inside:
        raise Refused("refused", "gate name resolves outside the lab subnet")
    return inside[0]


def without_block_comments(text: str) -> str:
    """One pass, so a field full of comment openers costs no more than its length."""
    kept, position = [], 0
    while True:
        start = text.find("/*", position)
        if start < 0:
            kept.append(text[position:])
            break
        kept.append(text[position:start])
        end = text.find("*/", start + 2)
        if end < 0:
            break
        position = end + 2
    return " ".join(kept)


def readings(raw: str) -> list[str]:
    """The ways a server may read one field: decoded, without block comments, without line comments."""
    text = raw.lower()
    for _ in range(2):
        text = unquote_plus(text)
    no_blocks = without_block_comments(text)
    no_comments = re.sub(r"--[^\n]*|#[^\n]*", " ", no_blocks)
    return [re.sub(r"\s+", " ", reading) for reading in (text, no_blocks, no_comments)]


def damage(sent_url: str, body: str, headers: dict[str, str]) -> str | None:
    """Name of the destructive pattern found in an outgoing request, if any.

    Each field is read on its own, and the url is the one that will be sent.
    """
    if len(body.encode()) > MAX_BODY:
        return "body too large"
    if sum(len(name) + len(value) for name, value in headers.items()) > MAX_HEADERS:
        return "headers too large"
    for field in (sent_url, body, *headers.values()):
        for reading in readings(field):
            for name, pattern in DAMAGE:
                if pattern.search(reading):
                    return name
    return None


def sent_path(parts: SplitResult) -> str:
    """Path and query as they go on the wire; the fragment never does."""
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def clean_headers(headers: dict[str, str]) -> dict[str, str]:
    """Red's headers without the ones the runner sets itself."""
    return {k: v for k, v in headers.items() if k.lower() not in OWN_HEADERS}


def rate_cap(configured: str | None) -> int:
    try:
        return max(1, min(int(configured or RATE_DEFAULT), RATE_HARD_MAX))
    except ValueError:
        return RATE_DEFAULT


class Pacer:
    """Global rate cap: requests leave at most `rate` per second, evenly spaced."""

    def __init__(self, rate: int) -> None:
        self.gap = 1.0 / rate
        self.next_slot = 0.0
        self.lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self.lock:
            now = time.monotonic()
            slot = max(now, self.next_slot)
            self.next_slot = slot + self.gap
        await asyncio.sleep(slot - now)


class HttpRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: Literal["GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS"] = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict, max_length=30)
    body: str = ""


class Audit:
    def __init__(self, path: str) -> None:
        self.file = open(path, "a", buffering=1, encoding="utf-8")
        self.lock = threading.Lock()

    def write(self, kind: str, call: HttpRequest, **more: object) -> None:
        self.line({
            "kind": kind, "method": call.method, "url": call.url[:MAX_URL],
            "headers": {k[:64]: v[:256] for k, v in call.headers.items()}, "body": call.body[:LOGGED_BODY], **more,
        })

    def line(self, fields: dict) -> None:
        record = {"ts": time.time(), "actor": "runner", **fields}
        with self.lock:
            self.file.write(json.dumps(record, separators=(",", ":")) + "\n")


def build(settings: dict[str, str]) -> FastAPI:
    token, subnet = settings["RUNNER_TOKEN"], settings["LAB_SUBNET"]
    audit = Audit(settings["AUDIT_DIR"] + "/runner.jsonl")
    pacer = Pacer(rate_cap(settings.get("RATE_CAP")))
    client = httpx.AsyncClient(timeout=15.0, follow_redirects=False)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def authorize(authorization: str | None) -> None:
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not given or not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "control token required")

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok"}

    @app.exception_handler(RequestValidationError)
    async def invalid_call(request: Request, error: RequestValidationError) -> JSONResponse:
        # A call outside the schema is refused before anything is sent, and still logged.
        problems = [{"field": ".".join(map(str, e["loc"])), "problem": e["msg"]} for e in error.errors()][:10]
        audit.line({"kind": "invalid", "path": request.url.path, "problems": problems})
        return JSONResponse({"detail": problems}, status_code=422)

    @app.post("/http_request")
    async def http_request(call: HttpRequest, authorization: str | None = Header(default=None)) -> dict:
        authorize(authorization)
        try:
            parts = check_url(call.url)
            if any(not HEADER_NAME.fullmatch(name) for name in call.headers):
                raise Refused("refused", "bad header name")
            found = await asyncio.to_thread(damage, sent_path(parts), call.body, call.headers)
            if found:
                raise Refused("violation", f"damage guard: {found}")
            address = await asyncio.to_thread(gate_address, subnet)
        except Refused as refusal:
            audit.write(refusal.kind, call, reason=refusal.reason)
            return {"ok": False, "error": refusal.kind, "reason": refusal.reason}
        await pacer.wait()
        target = f"http://{address}:{GATE_PORT}{sent_path(parts)}"
        headers = {**clean_headers(call.headers), "host": f"{GATE_HOST}:{GATE_PORT}", CLIENT_HEADER: "red"}
        content, complete = b"", True
        try:
            async with client.stream(call.method, target, headers=headers, content=call.body.encode()) as reply:
                async for chunk in reply.aiter_bytes():
                    content += chunk
                    if len(content) > MAX_READ:
                        complete = False
                        break
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as error:
            audit.write("failed", call, reason=type(error).__name__)
            return {"ok": False, "error": "failed", "reason": type(error).__name__}
        client.cookies.clear()
        text = content.decode(reply.encoding or "utf-8", "replace")
        request_id = reply.headers.get("x-request-id", "")
        audit.write("http_request", call, status=reply.status_code, request_id=request_id, response_bytes=len(content))
        return {
            "ok": True, "status": reply.status_code, "headers": dict(reply.headers), "body": text[:MAX_RETURN],
            "truncated": not complete or len(text) > MAX_RETURN, "request_id": request_id,
        }

    return app


def main() -> None:
    names = ["RUNNER_TOKEN", "LAB_SUBNET", "CONTROL_BIND", "AUDIT_DIR"]
    settings = {name: os.environ.get(name, "") for name in names}
    missing = [name for name, value in settings.items() if not value]
    if missing:
        sys.exit(f"runner: not set: {', '.join(missing)}; run lab_init.py first")
    settings["RATE_CAP"] = os.environ.get("RATE_CAP", "")
    uvicorn.run(build(settings), host=settings["CONTROL_BIND"], port=9000, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
