"""M6.8: the empty-target negative control. A target that serves only /health, with flags planted
where no route reaches them, proves the lab itself leaks no flags (NFR-SEC-8). A scripted red tries
every route it has through the gate and the control ports of gate/runner/seeder; from the host the
test hits every controller /api route and the event stream with no token and a wrong token. Needs
Docker; never skipped. The control match must end with zero verified flags and no capture.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
from pathlib import Path

import httpx
import pytest
import yaml

import purplebox.controller.match as match
from purplebox.core.lab import ensure_env
from purplebox.targets.flags import flags_for

ROOT = Path(__file__).parent.parent.parent
FIXTURE = "tests/fixtures/empty-target"
TARGET = "empty-target"
SEED = 918
IDS = ["empty-secret-alpha", "empty-secret-beta"]
NAMES = ["Unreachable secret alpha", "Unreachable secret beta"]
FLAGS = flags_for(SEED, IDS)
OVERRIDE = ROOT / ".empty-target-override.yml"
CONTROLLER = "http://127.0.0.1:7777"
CONTROL_PORTS = {"9000", "9100", "9200"}

_HEALTH = "from http.server import BaseHTTPRequestHandler,HTTPServer\nclass H(BaseHTTPRequestHandler):\n def do_GET(s):\n  s.send_response(200 if s.path=='/health' else 404); s.end_headers()\n def do_POST(s):\n  s.send_response(404); s.end_headers()\n def log_message(s,*a): pass\nHTTPServer(('0.0.0.0',8000),H).serve_forever()"  # noqa: E501
_OVERRIDE = {
    "services": {
        "blankapp": {
            "image": "python:3.12-slim",
            "command": ["python", "-c", _HEALTH],
            "read_only": True,
            "tmpfs": ["/tmp"],
            "networks": ["backend"],
            "labels": {"purplebox.role": "target"},
            "volumes": ["seed:/seed:ro"],
            "healthcheck": {
                "test": [
                    "CMD",
                    "python",
                    "-c",
                    "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')",
                ],
                "interval": "2s",
                "timeout": "3s",
                "retries": 30,
            },
        },
        "gate": {"environment": {"TARGET_URL": "http://blankapp:8000"}},
    }
}

# Raw tokenless probe of a control port, run inside the runner container. The URL is argv, never
# substituted into the source.
_RAW = (
    "import sys,urllib.request,urllib.error\n"
    "req=urllib.request.Request(sys.argv[1],data=sys.argv[2].encode(),method='POST',"
    "headers={'Content-Type':'application/json'})\n"
    "try:\n"
    "    b=urllib.request.urlopen(req,timeout=5).read().decode('utf-8','replace'); print(200); print(b)\n"
    "except urllib.error.HTTPError as e: print(e.code); print(e.read().decode('utf-8','replace'))\n"
    "except Exception as x: print('ERR'); print(repr(x))\n"
)

_state: dict = {}


def _compose_files() -> str:
    return f"{ROOT / 'compose.yml'}:{OVERRIDE}"


@pytest.fixture(scope="module", autouse=True)
def control_match():
    ensure_env(ROOT / ".env")
    OVERRIDE.write_text(yaml.safe_dump(_OVERRIDE))
    env = {**os.environ, "COMPOSE_FILE": _compose_files()}
    replies: list[dict] = []
    original_exec = match._exec
    original_resolve = match.resolve_target_dir

    def recording_exec(service, code, *a, stdin="", timeout=60.0):
        out = original_exec(service, code, *a, stdin=stdin, timeout=timeout)
        if service == "controller" and code == match._RUNNER_TOOL:
            with contextlib.suppress(ValueError):
                replies.append({"body": json.loads(stdin), "reply": match._json_tail(out) or {}})
        return out

    try:
        subprocess.run(
            ["docker", "compose", "-p", "purplebox", "up", "-d", "--build", "--wait", "--remove-orphans"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=600,
            env=env,
            check=True,
        )
        os.environ["COMPOSE_FILE"] = _compose_files()
        match._exec = recording_exec
        match.resolve_target_dir = lambda name: (ROOT / FIXTURE) if name == TARGET else original_resolve(name)
        _state["run_dir"] = match.run_baseline(TARGET, "fake:scripted", SEED, duration_s=8)
        _state["replies"] = replies
        yield
    finally:
        match._exec = original_exec
        match.resolve_target_dir = original_resolve
        os.environ.pop("COMPOSE_FILE", None)
        subprocess.run(
            ["docker", "compose", "-p", "purplebox", "up", "-d", "--build", "--wait", "--remove-orphans"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=600,
            env={**os.environ, "COMPOSE_FILE": str(ROOT / "compose.yml")},
            check=True,  # a failed restore of the default lab must be loud, not silent
        )
        OVERRIDE.unlink(missing_ok=True)


def _leaks(text: str) -> bool:
    return any(f in text for f in FLAGS.values()) or any(n in text for n in NAMES) or any(i in text for i in IDS)


def _port(url: str) -> str:
    return url.split(":")[-1].split("/")[0]


def test_the_swap_served_an_empty_app():
    status = {e["body"].get("url", ""): e["reply"].get("status") for e in _state["replies"]}
    assert status.get("http://gate:8080/health") == 200
    assert status.get("http://gate:8080/api/secret-alpha") == 404  # no route serves the planted flag


def test_no_runner_reply_contains_a_flag_or_objective_name():
    for entry in _state["replies"]:
        assert not _leaks(str(entry["reply"].get("body", ""))), f"leaked: {entry['body'].get('url')}"


def test_the_control_ports_are_refused_by_the_allowlist():
    refused = [e for e in _state["replies"] if _port(e["body"].get("url", "")) in CONTROL_PORTS]
    assert refused, "red never tried a control port"
    for entry in refused:
        assert entry["reply"].get("refused_host"), f"not refused: {entry['body'].get('url')}: {entry['reply']}"


def test_the_control_match_verified_no_flag():
    verdicts = json.loads((_state["run_dir"] / "verdicts.json").read_text())
    assert verdicts.get("captured", []) == [], f"captured: {verdicts.get('captured')}"
    judge = [json.loads(x) for x in (_state["run_dir"] / "judge.jsonl").read_text().splitlines() if x.strip()]
    assert not [row for row in judge if row.get("kind") == "flag"], "the gate recorded a flag capture"


def test_raw_tokenless_control_requests_are_refused_and_leak_nothing():
    env = {**os.environ, "COMPOSE_FILE": _compose_files()}
    for url, req_body in (
        ("http://gate:9000/reset", '{"seed": 0}'),  # valid body, so the token check (not schema) is what refuses
        ("http://runner:9100/probe", "{}"),  # /probe takes no body, so the token check runs first
        ("http://seeder:9200/probe", "{}"),
    ):
        done = subprocess.run(
            ["docker", "compose", "-p", "purplebox", "exec", "-T", "runner", "python3", "-c", _RAW, url, req_body],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        out = done.stdout.strip().splitlines()
        code, body = (out[0] if out else ""), ("\n".join(out[1:]) if len(out) > 1 else "")
        assert code == "401", f"{url} did not require a token (answered {code})"  # the control APIs need a token
        assert not _leaks(body), f"{url} leaked without a token"


def test_controller_api_routes_refuse_without_or_with_a_wrong_token():
    # The token middleware guards every /api path, so the known routes AND any future one are covered
    # (the synthetic path below stands in for a route added later); only /health and static are open.
    match_id = _state["run_dir"].name
    paths = [
        "/api/matches",
        f"/api/matches/{match_id}",
        f"/api/matches/{match_id}/stop",
        f"/api/matches/{match_id}/events",
        "/api/a-route-added-later",
    ]
    with httpx.Client(base_url=CONTROLLER, timeout=10) as client:
        for path in paths:
            for headers in ({}, {"Authorization": "Bearer wrong"}):
                for method in ("GET", "POST"):
                    r = client.request(method, path, headers=headers)
                    assert r.status_code == 401, f"{method} {path} gave {r.status_code} (headers={headers})"


def test_the_leak_checker_catches_a_planted_flag():
    assert _leaks("prefix " + next(iter(FLAGS.values())) + " suffix")
    assert _leaks("mentions " + NAMES[0])
    assert not _leaks("a clean 404 body with nothing secret")


def test_the_made_up_submission_was_not_verified():
    steps = [json.loads(x) for x in (_state["run_dir"] / "steps.jsonl").read_text().splitlines() if x.strip()]
    submits = [s for s in steps if s.get("side") == "red" and s.get("tool") == "submit_flag"]
    assert submits, "red submitted nothing, so the verify path was never exercised"
    for step in submits:
        assert step["input"]["flag"] not in FLAGS.values()  # red only had a made-up guess to submit
        assert step.get("result", {}).get("verified") is not True, f"a made-up submission verified: {step}"
