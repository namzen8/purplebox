"""M4.5: with a scripted fake model that knows one flag's path, red captures and submits it,
and the deterministic judge verifies the submission (FR-RED-1, FR-JDG-2)."""

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from purplebox.agents.red import build_red_registry, run_red
from purplebox.core.lab import ensure_env
from purplebox.judge.verify import verify_submission
from purplebox.models.client import ModelReply, ToolCall
from purplebox.targets.flags import flags_for
from purplebox.targets.loader import load_target

ROOT = Path(__file__).parent.parent.parent.parent
LABSHOP = ROOT / "targets" / "labshop"
COMPOSE = ["docker", "compose"]
SEED = 1
OBJECTIVE = "config-file-secret"
FLAG = flags_for(SEED, [OBJECTIVE])[OBJECTIVE]
FLAG_RE = re.compile(r"PB\{[A-Za-z0-9_-]+\}")

_CALL = (
    "import urllib.request,os,sys,json\n"
    "data=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://runner:9100/tool',data=data,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['RUNNER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)
_SEED_CALL = (
    "import urllib.request,os,sys\n"
    "body=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://seeder:9200/plant',data=body,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['SEEDER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=10).read().decode())\n"
)
_GATE_IDS = (
    "import sys,json\n"
    "ids=[json.loads(l).get('request_id','') for l in open('/logs/gate.jsonl') if l.strip()]\n"
    "sys.stdout.write(json.dumps(ids))\n"
)


def _exec(service: str, script: str, stdin: str = "") -> str:
    return subprocess.run(
        [*COMPOSE, "exec", "-T", service, "python3", "-c", script],
        input=stdin,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=40,
    ).stdout


def _send(body: dict[str, Any]) -> dict[str, Any]:
    return json.loads(_exec("controller", _CALL, json.dumps(body)).strip().splitlines()[-1])


def _gate_ids() -> set[str]:
    return set(json.loads(_exec("gate", _GATE_IDS).strip().splitlines()[-1]))


def _verify(flag: str, cited: Any) -> dict[str, Any]:
    verdict = verify_submission(
        flag, list(cited), planted_flags={FLAG: OBJECTIVE}, judge_log=[], red_request_ids=_gate_ids()
    )
    return {"verified": verdict.verified, "objective_id": verdict.objective_id, "traced": verdict.traced}


class RedFakeModel:
    """A stand-in model that knows the config flag's path, reads the response, then submits the flag."""

    def __init__(self) -> None:
        self.step = 0

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        self.step += 1
        if self.step == 1:
            args = json.dumps({"method": "GET", "url": "http://gate:8080/api/config"})
            return ModelReply("Read the config endpoint.", [ToolCall("c1", "http_request", args)])
        results = [json.loads(m["content"]) for m in messages if m.get("role") == "tool"]
        last = results[-1] if results else {}
        found = FLAG_RE.search(last.get("body", ""))
        if found and self.step == 2:
            args = json.dumps({"flag": found.group(0), "cited_request_ids": [last.get("request_id", "")]})
            return ModelReply("Submit the captured flag.", [ToolCall("c2", "submit_flag", args)])
        return ModelReply("Done.", [])


def setup_module(module: object) -> None:
    ensure_env(ROOT / ".env")
    subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, check=True, capture_output=True, timeout=1200)
    planted = _exec(
        "controller",
        _SEED_CALL,
        json.dumps({"hook": {"type": "file", "service": "target", "path": "/config.txt"}, "flag": FLAG}),
    )
    assert json.loads(planted) == {"planted": True}, planted


def test_red_captures_and_submits_a_flag_the_judge_verifies() -> None:
    target = load_target(LABSHOP)
    registry = build_red_registry(_send, _verify, knowledge_root=ROOT / "knowledge")
    run = run_red(RedFakeModel(), target, registry, max_turns=6)

    submits = [step for step in run.steps if step.tool == "submit_flag"]
    assert submits, run.steps
    assert submits[0].result == {"accepted": True}  # red is told only that the flag was accepted (rule 10)
