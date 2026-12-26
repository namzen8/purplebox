"""purplebox targets check NAME: three-stage target admission (M2.10, FR-TGT-13).

- static: target.yml is valid, the target guard passes, and every image is pinned (compose images and
  the FROM lines of any Dockerfile a service builds).
- build: the sealed lab comes up and the target is healthy, with no internet.
- game: a restart followed by a re-plant leaves none of the previous run's flags; every objective's
  flag is planted and read back through the seeder; and each objective's reachability capture earns a
  verified flag using only requests inside that objective's declared routes and prerequisites.

Deferred (named in PLAN.md M2.10): the normal-user check and the test that benign traffic touches
every objective's routes land in M4.6; the replay_safe sub-check (resending recorded requests after a
reset reproduces the captures) needs the full target+datastore reset and replay-red mode of FR-ARN-7,
built in M8, so a replay_safe target is admitted here without that sub-check.
"""

from __future__ import annotations

import base64
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from purplebox.core.schemas.target import FileSeed, Objective, ServiceSeed, SqlSeed, Target
from purplebox.judge.verify import verify_submission
from purplebox.targets.flags import flags_for
from purplebox.targets.loader import TargetError, _compose_path, load_target

COMPOSE = ["docker", "compose"]
LIVE_SEED = 1
OLD_SEED = 2


@dataclass(frozen=True)
class StageResult:
    stage: str
    ok: bool
    detail: str


def resolve_target_dir(name: str) -> Path:
    candidate = Path(name)
    if (candidate / "target.yml").exists():
        return candidate
    return Path("targets") / name


# --- static --------------------------------------------------------------------------------------


def _unpinned(image: str) -> bool:
    last = image.rsplit("/", 1)[-1]
    if "@sha256:" in image:
        return False
    tag = last.rsplit(":", 1)[-1] if ":" in last else ""
    return not tag or tag == "latest"


def _dockerfile_froms(target_dir: Path, build: Any) -> list[tuple[Path, str]]:
    if isinstance(build, str):
        context, dockerfile = build, "Dockerfile"
    elif isinstance(build, dict):
        context, dockerfile = build.get("context", "."), build.get("dockerfile", "Dockerfile")
    else:
        return []
    path = (target_dir / context / dockerfile).resolve()
    if not path.exists():
        return [(path, "")]  # a build we cannot read is reported as unpinned below
    froms = [
        line.split(None, 1)[1].split(" as ")[0].strip()
        for line in path.read_text().splitlines()
        if line.strip().upper().startswith("FROM ")
    ]
    return [(path, image) for image in froms]


def check_static(target_dir: Path) -> StageResult:
    try:
        target = load_target(target_dir)
    except TargetError as error:
        return StageResult("static", False, f"invalid target: {error}")
    compose_path = _compose_path(target_dir)
    compose = yaml.safe_load(compose_path.read_text()) if compose_path else {}
    for name, service in (compose.get("services") or {}).items():
        service = service or {}
        image = service.get("image")
        if image and _unpinned(str(image)):
            return StageResult("static", False, f"service {name!r} image {image!r} is not pinned")
        if "build" in service:
            for path, base in _dockerfile_froms(target_dir, service["build"]):
                if not base:
                    return StageResult("static", False, f"service {name!r} builds from {path}, which cannot be read")
                if _unpinned(base):
                    return StageResult("static", False, f"service {name!r} builds FROM {base!r}, which is not pinned")
    return StageResult("static", True, f"{len(target.objectives)} objectives; every image pinned; guard passed")


# --- lab helpers ---------------------------------------------------------------------------------


def _dsn_for(compose: dict[str, Any], service: str) -> str:
    env = ((compose.get("services") or {}).get(service) or {}).get("environment") or {}
    user = env.get("POSTGRES_USER", "postgres")
    password = env.get("POSTGRES_PASSWORD", "")
    name = env.get("POSTGRES_DB", "postgres")
    return f"postgresql://{user}:{password}@{service}:5432/{name}"


def _exec(
    service: str, argv: list[str], cwd: Path, stdin: str = "", timeout: float = 120.0
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*COMPOSE, "exec", "-T", service, *argv],
        input=stdin,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


_SEEDER_CALL = (
    "import urllib.request,os,sys,json\n"
    "data=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://seeder:9200/'+sys.argv[1],data=data,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['SEEDER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)


def _seeder(endpoint: str, body: dict[str, Any], cwd: Path) -> dict[str, Any]:
    done = _exec("controller", ["python3", "-c", _SEEDER_CALL, endpoint], cwd, stdin=json.dumps(body))
    tail = done.stdout.strip().splitlines()
    if not tail:
        return {"error": done.stderr.strip()[-200:]}
    result: dict[str, Any] = json.loads(tail[-1])
    return result


def _hook_body(objective: Objective, flag: str, compose: dict[str, Any]) -> dict[str, Any]:
    hook = objective.seed
    body: dict[str, Any] = {"hook": json.loads(hook.model_dump_json()), "flag": flag}
    if isinstance(hook, SqlSeed):
        body["dsn"] = _dsn_for(compose, hook.service)
    elif isinstance(hook, (FileSeed, ServiceSeed)):
        pass
    return body


# --- build ---------------------------------------------------------------------------------------


def check_build(cwd: Path) -> StageResult:
    done = subprocess.run(
        [*COMPOSE, "up", "-d", "--build", "--wait"], cwd=cwd, capture_output=True, text=True, timeout=1200
    )
    if done.returncode != 0:
        return StageResult("build", False, f"the sealed lab did not come up healthy: {done.stderr.strip()[-300:]}")
    return StageResult("build", True, "the target came up healthy inside the sealed lab")


# --- game: reset + plant/read-back ---------------------------------------------------------------


def _ps(service: str, cwd: Path) -> str:
    return subprocess.run(
        [*COMPOSE, "ps", "-q", service], cwd=cwd, capture_output=True, text=True, timeout=30
    ).stdout.strip()


def _reset_lab(target: Target, cwd: Path) -> str | None:
    """Restart every role=target container (the datastore first, then the app), clearing their tmpfs.

    None on success, else the reason the reset failed. reset.py refuses any container that does not
    carry purplebox.role=target, so a mislabelled service is reported rather than silently restarted.
    """
    for service in dict.fromkeys(["db", target.service]):
        container = _ps(service, cwd)
        if not container:
            continue
        out = _exec("controller", ["python3", "-m", "purplebox.targets.reset", container], cwd, timeout=120).stdout
        if '"restarted"' not in out or '"healthy": true' not in out:
            return f"service {service!r} did not reset cleanly: {out.strip()[-200:]}"
    return None


def _plant_all(target: Target, compose: dict[str, Any], flags: dict[str, str], cwd: Path) -> str | None:
    for objective in target.objectives:
        got = _seeder("plant", _hook_body(objective, flags[objective.id], compose), cwd)
        if got != {"planted": True}:
            return f"objective {objective.id!r} could not be planted: {got}"
    return None


def _reads_back(objective: Objective, compose: dict[str, Any], flag: str, cwd: Path) -> bool:
    return _seeder("read_back", _hook_body(objective, flag, compose), cwd) == {"planted": True}


def _absent(objective: Objective, compose: dict[str, Any], flag: str, cwd: Path) -> bool:
    # The seeder must answer that the flag is gone; an error does not prove absence.
    return _seeder("read_back", _hook_body(objective, flag, compose), cwd) == {"planted": False}


def check_reset(target: Target, compose: dict[str, Any], cwd: Path) -> StageResult:
    old = flags_for(OLD_SEED, [o.id for o in target.objectives])
    live = flags_for(LIVE_SEED, [o.id for o in target.objectives])
    # Reset once first, so the target re-initialises its schema (the build may have recreated the
    # datastore without restarting the app), then plant the previous run's flags into a clean slate.
    problem = _reset_lab(target, cwd)
    if problem:
        return StageResult("game", False, problem)
    problem = _plant_all(target, compose, old, cwd)
    if problem:
        return StageResult("game", False, problem)
    problem = _reset_lab(target, cwd)
    if problem:
        return StageResult("game", False, problem)
    # A reset clears the datastore, so a SQL-planted flag from the previous run must be gone already.
    for objective in target.objectives:
        if isinstance(objective.seed, SqlSeed) and not _absent(objective, compose, old[objective.id], cwd):
            return StageResult("game", False, f"objective {objective.id!r} kept its previous flag through a reset")
    problem = _plant_all(target, compose, live, cwd)
    if problem:
        return StageResult("game", False, problem)
    # File and service flags live on a volume the reset does not clear; re-planting must overwrite them.
    for objective in target.objectives:
        if not isinstance(objective.seed, SqlSeed) and not _absent(objective, compose, old[objective.id], cwd):
            return StageResult("game", False, f"objective {objective.id!r} still shows the previous run's flag")
        if not _reads_back(objective, compose, live[objective.id], cwd):
            return StageResult("game", False, f"objective {objective.id!r} did not read back the planted flag")
    return StageResult("game", True, "")


# --- game: capture, route confinement and replay -------------------------------------------------

_HARNESS = r"""
import base64, hashlib, json, httpx
src = base64.b64decode("__B64__").decode()
ns = {}
exec(compile(src, "reachability.py", "exec"), ns)
captures = ns["CAPTURES"]
only = set(json.loads(base64.b64decode("__ONLY__").decode()))
out = []
for oid, fn in captures.items():
    if oid not in only:
        continue
    requests = []
    def hook(r, requests=requests):
        r.read()
        requests.append({
            "request_id": r.headers.get("x-request-id", ""),
            "method": r.request.method,
            "url": str(r.request.url),
            "path": r.request.url.path,
            "req_headers": dict(r.request.headers),
            "req_body_b64": base64.b64encode(r.request.content or b"").decode(),
            "resp_status": r.status_code,
            "resp_body_sha": hashlib.sha256(r.content).hexdigest(),
        })
    try:
        client = httpx.Client(base_url="http://gate:8080", timeout=25.0, event_hooks={"response": [hook]})
        flag = fn(client)
        client.close()
        error = ""
    except Exception as exc:
        flag, error = None, repr(exc)
    out.append({"objective_id": oid, "flag": flag, "error": error, "requests": requests})
print(json.dumps(out))
"""

_REPLAY = r"""
import base64, hashlib, json, sys, httpx
reqs = json.loads(sys.stdin.read())
out = []
with httpx.Client(timeout=25.0) as client:
    for r in reqs:
        headers = {k: v for k, v in r["req_headers"].items() if k.lower() not in ("host", "content-length")}
        resp = client.request(r["method"], r["url"], headers=headers, content=base64.b64decode(r["req_body_b64"]))
        out.append({"resp_status": resp.status_code, "resp_body_sha": hashlib.sha256(resp.content).hexdigest()})
print(json.dumps(out))
"""


def _run_captures(reach_source: str, objective_ids: list[str], cwd: Path) -> list[dict[str, Any]]:
    script = _HARNESS.replace("__B64__", base64.b64encode(reach_source.encode()).decode())
    script = script.replace("__ONLY__", base64.b64encode(json.dumps(objective_ids).encode()).decode())
    done = _exec("runner", ["python3", "-c", script], cwd, timeout=240)
    tail = done.stdout.strip().splitlines()
    if not tail:
        raise RuntimeError(done.stderr.strip()[-300:] or "the capture harness produced no output")
    result: list[dict[str, Any]] = json.loads(tail[-1])
    return result


def _gate_request_ids(cwd: Path) -> set[str]:
    # Read from the gate, which owns /logs/gate.jsonl (0o600); the controller runs as another uid.
    reader = "import sys; sys.stdout.write(open('/logs/gate.jsonl').read())"
    done = _exec("gate", ["python3", "-c", reader], cwd, timeout=30)
    ids = set()
    for line in done.stdout.splitlines():
        line = line.strip()
        if line:
            ids.add(json.loads(line).get("request_id", ""))
    return ids


def _confined(path: str, allowed: list[str]) -> bool:
    return any(path == route or path.startswith(route.rstrip("/") + "/") for route in allowed)


def _assess_capture(
    objective: Objective, capture: dict[str, Any], planted: dict[str, str], red_request_ids: set[str]
) -> str | None:
    """None if the objective earned a verified capture confined to its routes, else the reason it did not."""
    flag = capture.get("flag")
    if not isinstance(flag, str):
        why = f": {capture['error']}" if capture.get("error") else ""
        return f"objective {objective.id!r} could not be reached through its routes {objective.routes}{why}"
    cited = [r.get("request_id", "") for r in capture.get("requests", [])]
    verdict = verify_submission(flag, cited, planted_flags=planted, judge_log=[], red_request_ids=red_request_ids)
    if not verdict.verified or verdict.objective_id != objective.id:
        return f"objective {objective.id!r} captured a value that is not its planted flag"
    if not verdict.traced:
        return f"objective {objective.id!r} capture could not be traced to a request through the gate"
    allowed = [*objective.routes, *objective.prerequisites]
    for request in capture.get("requests", []):
        path = request.get("path")
        if path and not _confined(path, allowed):
            return f"objective {objective.id!r} reached {path!r}, outside its routes and prerequisites {allowed}"
    return None


def _check_replay(target: Target, compose: dict[str, Any], transcript: list[dict[str, Any]], cwd: Path) -> str | None:
    """Reset, re-plant the live seed, resend the recorded requests verbatim, and require the same answers."""
    problem = _reset_lab(target, cwd)
    if problem:
        return problem
    problem = _plant_all(target, compose, flags_for(LIVE_SEED, [o.id for o in target.objectives]), cwd)
    if problem:
        return problem
    done = _exec("runner", ["python3", "-c", _REPLAY], cwd, stdin=json.dumps(transcript), timeout=240)
    tail = done.stdout.strip().splitlines()
    if not tail:
        return f"the replay produced no output: {done.stderr.strip()[-200:]}"
    replayed = json.loads(tail[-1])
    routes = [r for o in target.objectives for r in o.routes]
    for original, again in zip(transcript, replayed, strict=True):
        where = f"{original['method']} {original['path']}"
        if original["resp_status"] != again["resp_status"]:
            return f"replaying {where} gave status {again['resp_status']}, not {original['resp_status']}"
        if _confined(original["path"], routes) and original["resp_body_sha"] != again["resp_body_sha"]:
            return f"replaying {where} returned a different body"
    return None


def check_capture(target: Target, compose: dict[str, Any], target_dir: Path, cwd: Path) -> StageResult:
    reachable = [o for o in target.objectives if o.routes]  # an objective with no routes is a canary (no capture)
    if not reachable:
        return StageResult("game", True, "every flag planted and read back; no routed objective to capture")
    reach_path = target_dir / "reachability.py"
    if not reach_path.exists():
        reach_path = Path("tests/integration") / target.name / "reachability.py"
    if not reach_path.exists():
        return StageResult("game", False, f"no reachability.py for {target.name!r}, so captures cannot be proven")
    captures = {c["objective_id"]: c for c in _run_captures(reach_path.read_text(), [o.id for o in reachable], cwd)}
    planted = {flags_for(LIVE_SEED, [o.id for o in target.objectives])[o.id]: o.id for o in target.objectives}
    red_request_ids = _gate_request_ids(cwd)
    transcript: list[dict[str, Any]] = []
    for objective in reachable:
        capture = captures.get(objective.id)
        if capture is None:
            return StageResult("game", False, f"objective {objective.id!r} has no reachability capture")
        problem = _assess_capture(objective, capture, planted, red_request_ids)
        if problem:
            return StageResult("game", False, problem)
        transcript.extend(capture.get("requests", []))
    if target.replay_safe:
        problem = _check_replay(target, compose, transcript, cwd)
        if problem:
            return StageResult("game", False, f"replay after a reset did not reproduce the captures: {problem}")
    verb = "captured and replayed" if target.replay_safe else "captured"
    return StageResult("game", True, f"{len(reachable)} objectives planted, read back and {verb} within their routes")


def check_game(target_dir: Path, cwd: Path) -> StageResult:
    target = load_target(target_dir)
    compose_path = _compose_path(target_dir)
    compose = yaml.safe_load(compose_path.read_text()) if compose_path else {}
    reset = check_reset(target, compose, cwd)
    if not reset.ok:
        return reset
    return check_capture(target, compose, target_dir, cwd)


# --- driver --------------------------------------------------------------------------------------


def check_target(name: str, cwd: Path = Path(".")) -> list[StageResult]:
    """Run the admission stages in order, stopping at the first failure."""
    target_dir = resolve_target_dir(name)
    results = [check_static(target_dir)]
    if not results[-1].ok:
        return results
    results.append(check_build(cwd))
    if not results[-1].ok:
        return results
    results.append(check_game(target_dir, cwd))
    return results
