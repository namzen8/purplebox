"""M13.2a: red's scan executor runs Nuclei against the gate only, with validated selectors.

The real Nuclei binary and its templates are baked into the runner image in M13.2b; here a stub
scanner stands in, so the allowlist, selector validation, rate pinning and JSONL parsing are tested
offline.
"""

from __future__ import annotations

import json
from pathlib import Path

from purplebox.runner.tools.scan import scan


def _stub_scanner(tmp_path: Path, findings: list[dict]) -> str:
    lines = "".join("printf '%s\\n' " + repr(json.dumps(f)) + "\n" for f in findings)
    stub = tmp_path / "nuclei"
    stub.write_text("#!/bin/sh\n" + lines)
    stub.chmod(0o755)
    return str(stub)


async def test_scan_refuses_a_non_gate_target() -> None:
    result = await scan("http://example.com/", tags=["cve"], rps=10, nuclei="/does-not-matter")
    assert result["refused_host"] is True
    assert "gate" in result["reason"]


async def test_scan_parses_findings_from_the_scanner(tmp_path: Path) -> None:
    stub = _stub_scanner(
        tmp_path,
        [
            {
                "template-id": "CVE-2021-0001",
                "info": {"name": "Example", "severity": "high"},
                "matched-at": "http://gate:8080/api/config",
            }
        ],
    )
    result = await scan("http://gate:8080/api", tags=["cve"], rps=10, nuclei=stub)
    assert result["count"] == 1
    assert result["findings"][0] == {
        "template": "CVE-2021-0001",
        "name": "Example",
        "severity": "high",
        "matched_at": "http://gate:8080/api/config",
    }


async def test_scan_rejects_an_unsafe_selector() -> None:
    result = await scan("http://gate:8080/", tags=["cve; rm -rf /"], rps=10, nuclei="/x")
    assert "invalid" in result["error"]


async def test_scan_needs_a_selector() -> None:
    result = await scan("http://gate:8080/", rps=10, nuclei="/x")
    assert "at least one" in result["error"]


async def test_scan_reports_a_missing_scanner() -> None:
    result = await scan("http://gate:8080/", tags=["cve"], rps=10, nuclei="/no/such/nuclei/binary")
    assert result["error"] == "the scanner is not available"
