"""Red's scan tool executor: run Nuclei's HTTP templates against the gate (M13.2).

Nuclei is invoked as a child process with an argv list, never a shell string, so a template id or tag
red chose is data, not code (safety rule 8). The target is validated against the same host allowlist as
http_request -- only the gate -- and Nuclei's request rate is pinned to the runner's global cap, so a
scan cannot reach another host or flood (rules 1, 2, 5). Only HTTP-protocol templates run. Findings come
back as structured data parsed from Nuclei's JSONL output.
"""

from __future__ import annotations

import asyncio
import json
import re
from asyncio.subprocess import PIPE
from typing import TYPE_CHECKING, Any

from purplebox.runner.allowlist import RefusedHost, check_url

if TYPE_CHECKING:
    from purplebox.core.audit import AuditLog

_TOKEN = re.compile(r"^[A-Za-z0-9._/-]{1,100}$")  # a template id or tag: a safe, bounded token
MAX_SELECTORS = 50
SCAN_TIMEOUT_S = 120.0


def _clean(values: Any, kind: str) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list):
        raise ValueError(f"{kind} must be a list of strings")
    cleaned = [str(v) for v in values][:MAX_SELECTORS]
    for value in cleaned:
        if not _TOKEN.match(value):
            raise ValueError(f"invalid {kind} selector: {value!r}")
    return cleaned


async def scan(
    url: str,
    tags: Any = None,
    templates: Any = None,
    *,
    rps: float,
    nuclei: str = "nuclei",
    audit: AuditLog | None = None,
    timeout_s: float = SCAN_TIMEOUT_S,
) -> dict[str, Any]:
    """Scan the gate with the chosen Nuclei HTTP templates/tags; return parsed findings or an error."""
    try:
        check_url(url, audit=audit, actor="red")  # only the gate; logs and raises on any other host
    except RefusedHost as refused:
        return {"refused_host": True, "reason": refused.reason, "url": url}
    try:
        tag_list = _clean(tags, "tags")
        template_list = _clean(templates, "templates")
    except ValueError as error:
        return {"error": str(error)}
    if not tag_list and not template_list:
        return {"error": "a scan needs at least one tag or template id"}

    argv = [
        nuclei,
        "-u",
        url,
        "-jsonl",
        "-silent",
        "-type",
        "http",
        "-rate-limit",
        str(max(1, int(rps))),
        "-disable-update-check",
        "-no-interactsh",
    ]
    for tag in tag_list:
        argv += ["-tags", tag]
    for template in template_list:
        argv += ["-id", template]

    try:
        proc = await asyncio.create_subprocess_exec(*argv, stdout=PIPE, stderr=PIPE)
    except FileNotFoundError:
        return {"error": "the scanner is not available"}
    try:
        out, _err = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return {"error": "the scan timed out"}

    findings = []
    for line in out.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue  # Nuclei can print non-JSON notices; findings are JSON lines
        info = record.get("info") or {}
        findings.append(
            {
                "template": record.get("template-id") or record.get("templateID"),
                "name": info.get("name"),
                "severity": info.get("severity"),
                "matched_at": record.get("matched-at") or record.get("matched_at"),
            }
        )
    return {"findings": findings, "count": len(findings)}
