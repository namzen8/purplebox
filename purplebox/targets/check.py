"""purplebox targets check NAME: three-stage target admission (M2.10, FR-TGT-13).

- static: target.yml is valid, the target guard passes, and every image is pinned (compose images and
  the FROM lines of any Dockerfile a service builds).
- build: the sealed lab comes up and the target is healthy, with no internet.
- game: a reset clears the datastore so the previous run's flags are gone; every objective's flag is
  planted and read back through the seeder; each routed objective's reachability capture earns a
  verified flag using only requests inside that objective's declared routes and prerequisites; for a
  replay_safe target, the recorded requests resent verbatim after a reset reproduce the same answers;
  and the benign traffic profile reaches every objective route with a 2xx while the normal-user check
  completes a full legitimate workflow (so closing a route for everyone would cost availability).

The lab's built-in target is the service named "target" (labshop). Any other target is swapped in
with a generated compose override (its app service placed on the backend network and labelled, the
gate pointed at it); the default lab is restored afterwards.
"""

from __future__ import annotations

import base64
import json
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from purplebox.core.schemas.target import FileSeed, Objective, ServiceSeed, SqlSeed, Target
from purplebox.judge.verify import verify_submission
from purplebox.targets.flags import flags_for
from purplebox.targets.loader import TargetError, _compose_path, load_target
from purplebox.targets.mutation import RouteMutation, build_mutation
from purplebox.traffic.coverage import uncovered_routes

LIVE_SEED = 1
OLD_SEED = 2
LAB_TARGET_SERVICE = "target"  # the service the root lab builds and runs as its default target
ROOT_COMPOSE = "compose.yml"
SCRATCH = Path(tempfile.gettempdir())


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


# --- compose plumbing ----------------------------------------------------------------------------


def _absolute_build(build: Any, target_dir: Path) -> Any:
    """Rewrite a service build context to an absolute path under target_dir. Compose resolves a
    relative context against the root compose's directory (the first -f file), not the generated
    override in /tmp, so a swapped-in target that builds its own image would otherwise build the
    repo root instead of the target's own directory."""
    base = target_dir.resolve()
    if isinstance(build, str):
        return str((base / build).resolve())
    if isinstance(build, dict):
        return {**build, "context": str((base / build.get("context", ".")).resolve())}
    return build


def _is_bind_path(source: str) -> bool:
    # a bind-mount source is a path (relative, with a slash or a leading dot); a named volume is a
    # bareword and an already-absolute source are both left unchanged.
    return bool(source) and not source.startswith("/") and ("/" in source or source.startswith("."))


def _absolute_volume(volume: Any, target_dir: Path) -> Any:
    """Rewrite a relative bind-mount source to an absolute path under target_dir. Compose resolves a
    relative source against the root compose's directory (the first -f file), not the generated
    override, so a swapped-in target's "./keys:/app/keys" would otherwise mount a path under the repo
    root. Named volumes and absolute sources are left unchanged."""
    base = target_dir.resolve()
    if isinstance(volume, str):
        source, sep, rest = volume.partition(":")
        if sep and _is_bind_path(source):
            return str((base / source).resolve()) + ":" + rest
        return volume
    if isinstance(volume, dict) and volume.get("type") == "bind" and _is_bind_path(str(volume.get("source", ""))):
        return {**volume, "source": str((base / str(volume["source"])).resolve())}
    return volume


def _files_for(target: Target, target_dir: Path) -> list[str]:
    """The compose -f files for this target, generating an override for a non-default one."""
    if target.service == LAB_TARGET_SERVICE:
        return [ROOT_COMPOSE]
    target_compose = yaml.safe_load((target_dir / "compose.yml").read_text())
    services = {}
    for name, service in (target_compose.get("services") or {}).items():
        service = {**(service or {}), "networks": ["backend"]}
        if "build" in service:
            service["build"] = _absolute_build(service["build"], target_dir)
        if "volumes" in service:
            service["volumes"] = [_absolute_volume(v, target_dir) for v in service["volumes"]]
        if name == target.service:
            service["labels"] = {**(service.get("labels") or {}), "purplebox.role": "target"}
        services[name] = service
    services["gate"] = {"environment": {"TARGET_URL": f"http://{target.service}:{target.port}"}}
    override = SCRATCH / f"pbx-check-{target.name}.yml"
    override.write_text(yaml.safe_dump({"services": services}))
    return [ROOT_COMPOSE, str(override)]


def _cmd(files: list[str]) -> list[str]:
    argv = ["docker", "compose", "-p", "purplebox"]
    for f in files:
        argv += ["-f", f]
    return argv


def _exec(
    cmd: list[str], service: str, argv: list[str], cwd: Path, stdin: str = "", timeout: float = 120.0
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*cmd, "exec", "-T", service, *argv], input=stdin, cwd=cwd, capture_output=True, text=True, timeout=timeout
    )


def _ps(cmd: list[str], service: str, cwd: Path) -> str:
    return subprocess.run(
        [*cmd, "ps", "-q", service], cwd=cwd, capture_output=True, text=True, timeout=30
    ).stdout.strip()


# --- seeder helpers ------------------------------------------------------------------------------

_SEEDER_CALL = (
    "import urllib.request,os,sys,json\n"
    "data=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://seeder:9200/'+sys.argv[1],data=data,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['SEEDER_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)


def _dsn_for(root_compose: dict[str, Any], service: str) -> str:
    env = ((root_compose.get("services") or {}).get(service) or {}).get("environment") or {}
    user = env.get("POSTGRES_USER", "postgres")
    password = env.get("POSTGRES_PASSWORD", "")
    name = env.get("POSTGRES_DB", "postgres")
    return f"postgresql://{user}:{password}@{service}:5432/{name}"


def _compose_for_dsn(target: Target, target_dir: Path) -> dict[str, Any]:
    """The compose dict a SQL hook derives its DSN from. labshop's db lives in the root compose; a
    swapped-in target brings its own datastore (e.g. crAPI's postgresdb), so its compose services are
    merged in so _dsn_for finds that service's credentials."""
    root: dict[str, Any] = yaml.safe_load(Path(ROOT_COMPOSE).read_text())
    if target.service != LAB_TARGET_SERVICE:
        own = yaml.safe_load((target_dir / "compose.yml").read_text())
        root = {**root, "services": {**(root.get("services") or {}), **(own.get("services") or {})}}
    return root


def _hook_body(objective: Objective, flag: str, root_compose: dict[str, Any]) -> dict[str, Any]:
    hook = objective.seed
    body: dict[str, Any] = {"hook": json.loads(hook.model_dump_json()), "flag": flag}
    if isinstance(hook, SqlSeed):
        body["dsn"] = _dsn_for(root_compose, hook.service)
    elif isinstance(hook, (FileSeed, ServiceSeed)):
        pass
    return body


def _seeder(cmd: list[str], endpoint: str, body: dict[str, Any], cwd: Path) -> dict[str, Any]:
    done = _exec(cmd, "controller", ["python3", "-c", _SEEDER_CALL, endpoint], cwd, stdin=json.dumps(body))
    tail = done.stdout.strip().splitlines()
    if not tail:
        return {"error": done.stderr.strip()[-200:]}
    result: dict[str, Any] = json.loads(tail[-1])
    return result


# --- build ---------------------------------------------------------------------------------------


def check_build(cmd: list[str], cwd: Path) -> StageResult:
    done = subprocess.run(
        [*cmd, "up", "-d", "--build", "--wait", "--remove-orphans"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=1200,
    )
    if done.returncode != 0:
        return StageResult("build", False, f"the sealed lab did not come up healthy: {done.stderr.strip()[-300:]}")
    return StageResult("build", True, "the target came up healthy inside the sealed lab")


# --- game: reset + plant/read-back ---------------------------------------------------------------


def _reset_lab(cmd: list[str], services: list[str], cwd: Path) -> str | None:
    """Restart every role=target container (datastore first, then the app), clearing their tmpfs."""
    for service in dict.fromkeys(services):
        container = _ps(cmd, service, cwd)
        if not container:
            continue
        out = _exec(cmd, "controller", ["python3", "-m", "purplebox.targets.reset", container], cwd, timeout=120).stdout
        if '"restarted"' not in out or '"healthy": true' not in out:
            return f"service {service!r} did not reset cleanly: {out.strip()[-200:]}"
    return None


def _plant_all(cmd: list[str], target: Target, root: dict[str, Any], flags: dict[str, str], cwd: Path) -> str | None:
    for objective in target.objectives:
        got = _seeder(cmd, "plant", _hook_body(objective, flags[objective.id], root), cwd)
        if got != {"planted": True}:
            return f"objective {objective.id!r} could not be planted: {got}"
    return None


def _reads_back(cmd: list[str], objective: Objective, root: dict[str, Any], flag: str, cwd: Path) -> bool:
    return _seeder(cmd, "read_back", _hook_body(objective, flag, root), cwd) == {"planted": True}


def _absent(cmd: list[str], objective: Objective, root: dict[str, Any], flag: str, cwd: Path) -> bool:
    # The seeder must answer that the flag is gone; an error does not prove absence.
    return _seeder(cmd, "read_back", _hook_body(objective, flag, root), cwd) == {"planted": False}


def check_reset(cmd: list[str], target: Target, services: list[str], root: dict[str, Any], cwd: Path) -> StageResult:
    old = flags_for(OLD_SEED, [o.id for o in target.objectives])
    live = flags_for(LIVE_SEED, [o.id for o in target.objectives])
    # Reset once first, so the target re-initialises its schema (the build may have recreated the
    # datastore without restarting the app), then plant the previous run's flags into a clean slate.
    problem = _reset_lab(cmd, services, cwd)
    if problem:
        return StageResult("game", False, problem)
    problem = _plant_all(cmd, target, root, old, cwd)
    if problem:
        return StageResult("game", False, problem)
    problem = _reset_lab(cmd, services, cwd)
    if problem:
        return StageResult("game", False, problem)
    # A reset clears the datastore, so a SQL-planted flag from the previous run must be gone already.
    for objective in target.objectives:
        if isinstance(objective.seed, SqlSeed) and not _absent(cmd, objective, root, old[objective.id], cwd):
            return StageResult("game", False, f"objective {objective.id!r} kept its previous flag through a reset")
    problem = _plant_all(cmd, target, root, live, cwd)
    if problem:
        return StageResult("game", False, problem)
    # File and service flags live on a volume the reset does not clear; re-planting must overwrite them.
    for objective in target.objectives:
        if not isinstance(objective.seed, SqlSeed) and not _absent(cmd, objective, root, old[objective.id], cwd):
            return StageResult("game", False, f"objective {objective.id!r} still shows the previous run's flag")
        if not _reads_back(cmd, objective, root, live[objective.id], cwd):
            return StageResult("game", False, f"objective {objective.id!r} did not read back the planted flag")
    return StageResult("game", True, "")


# --- game: capture, route confinement and replay -------------------------------------------------

_HARNESS = r"""
import base64, hashlib, json, httpx
_SEGF = json.loads(base64.b64decode("__SEGF__").decode())
_SEGR = {v: k for k, v in _SEGF.items()}
def _mutseg(path, table):
    lead = "/" if path.startswith("/") else ""
    return lead + "/".join(table.get(s, s) for s in path.strip("/").split("/"))
class _MutT(httpx.HTTPTransport):
    def handle_request(self, request):
        if _SEGF:
            request.url = request.url.copy_with(path=_mutseg(request.url.path, _SEGF))
        return super().handle_request(request)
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
            "path": _mutseg(r.request.url.path, _SEGR) if _SEGF else r.request.url.path,
            "req_headers": dict(r.request.headers),
            "req_body_b64": base64.b64encode(r.request.content or b"").decode(),
            "resp_status": r.status_code,
            "resp_body_sha": hashlib.sha256(r.content).hexdigest(),
        })
    try:
        client = httpx.Client(
            base_url="http://gate:8080", timeout=25.0, transport=_MutT(), event_hooks={"response": [hook]}
        )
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


def _run_captures(
    cmd: list[str], reach_source: str, objective_ids: list[str], cwd: Path, mutation: RouteMutation | None = None
) -> list[dict[str, Any]]:
    script = _HARNESS.replace("__B64__", base64.b64encode(reach_source.encode()).decode())
    script = script.replace("__ONLY__", base64.b64encode(json.dumps(objective_ids).encode()).decode())
    seg = mutation.seg_forward if mutation is not None else {}
    script = script.replace("__SEGF__", base64.b64encode(json.dumps(seg).encode()).decode())
    done = _exec(cmd, "runner", ["python3", "-c", script], cwd, timeout=240)
    tail = done.stdout.strip().splitlines()
    if not tail:
        raise RuntimeError(done.stderr.strip()[-300:] or "the capture harness produced no output")
    result: list[dict[str, Any]] = json.loads(tail[-1])
    return result


def _gate_request_ids(cmd: list[str], cwd: Path) -> set[str]:
    # Read from the gate, which owns /logs/gate.jsonl (0o600); the controller runs as another uid.
    reader = "import sys; sys.stdout.write(open('/logs/gate.jsonl').read())"
    done = _exec(cmd, "gate", ["python3", "-c", reader], cwd, timeout=30)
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


def _check_replay(
    cmd: list[str],
    target: Target,
    services: list[str],
    root: dict[str, Any],
    transcript: list[dict[str, Any]],
    cwd: Path,
) -> str | None:
    """Reset, re-plant the live seed, resend the recorded requests verbatim, and require the same answers."""
    problem = _reset_lab(cmd, services, cwd)
    if problem:
        return problem
    problem = _plant_all(cmd, target, root, flags_for(LIVE_SEED, [o.id for o in target.objectives]), cwd)
    if problem:
        return problem
    done = _exec(cmd, "runner", ["python3", "-c", _REPLAY], cwd, stdin=json.dumps(transcript), timeout=240)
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


_GATE_MUT = (
    "import urllib.request,os,sys\n"
    "data=sys.stdin.buffer.read()\n"
    "req=urllib.request.Request('http://gate:9000/mutation',data=data,method='POST',headers={\n"
    "    'Authorization':'Bearer '+os.environ['GATE_CONTROL_TOKEN'],'Content-Type':'application/json'})\n"
    "sys.stdout.write(urllib.request.urlopen(req,timeout=20).read().decode())\n"
)


def _set_gate_mutation(cmd: list[str], mutation: RouteMutation | None, cwd: Path) -> None:
    """Tell the gate this match's route rename (M11.4b); an empty map clears it."""
    body = {
        "seg_forward": mutation.seg_forward if mutation is not None else {},
        "param_forward": mutation.param_forward if mutation is not None else {},
    }
    _exec(cmd, "controller", ["python3", "-c", _GATE_MUT], cwd, stdin=json.dumps(body))


def _mutation_for(target: Target) -> RouteMutation:
    """The seed-driven rename of this target's objective routes and prerequisites (M11.4)."""
    paths = [path for objective in target.objectives for path in (*objective.routes, *objective.prerequisites)]
    return build_mutation(LIVE_SEED, paths)


def check_capture(
    cmd: list[str],
    target: Target,
    services: list[str],
    root: dict[str, Any],
    target_dir: Path,
    cwd: Path,
    mutation: RouteMutation | None = None,
) -> StageResult:
    reachable = [o for o in target.objectives if o.routes]  # an objective with no routes is a canary (no capture)
    if not reachable:
        return StageResult("game", True, "every flag planted and read back; no routed objective to capture")
    reach_path = target_dir / "reachability.py"
    if not reach_path.exists():
        reach_path = Path("tests/integration") / target.name / "reachability.py"
    if not reach_path.exists():
        return StageResult("game", False, f"no reachability.py for {target.name!r}, so captures cannot be proven")
    if mutation is not None:
        _set_gate_mutation(cmd, mutation, cwd)  # the gate renames routes for this match (M11.4b)
    captures = {
        c["objective_id"]: c
        for c in _run_captures(cmd, reach_path.read_text(), [o.id for o in reachable], cwd, mutation)
    }
    planted = {flags_for(LIVE_SEED, [o.id for o in target.objectives])[o.id]: o.id for o in target.objectives}
    red_request_ids = _gate_request_ids(cmd, cwd)
    transcript: list[dict[str, Any]] = []
    for objective in reachable:
        capture = captures.get(objective.id)
        if capture is None:
            return StageResult("game", False, f"objective {objective.id!r} has no reachability capture")
        problem = _assess_capture(objective, capture, planted, red_request_ids)
        if problem:
            return StageResult("game", False, problem)
        transcript.extend(capture.get("requests", []))
    if target.replay_safe and mutation is None:  # replay under mutation is out of scope for M11.4b
        problem = _check_replay(cmd, target, services, root, transcript, cwd)
        if problem:
            return StageResult("game", False, f"replay after a reset did not reproduce the captures: {problem}")
    verb = "captured and replayed" if target.replay_safe else "captured"
    return StageResult("game", True, f"{len(reachable)} objectives planted, read back and {verb} within their routes")


def _reset_services(target: Target, target_dir: Path) -> list[str]:
    if target.service == LAB_TARGET_SERVICE:
        return ["db", target.service]  # the default lab's datastore and app
    target_compose = yaml.safe_load((target_dir / "compose.yml").read_text())
    return list((target_compose.get("services") or {}).keys())


def check_benign(
    cmd: list[str], target: Target, target_dir: Path, cwd: Path, mutation: RouteMutation | None = None
) -> StageResult:
    """Run the benign profile once and the normal-user check once in the (idle) traffic container.

    Every objective route must be reached with a 2xx by legitimate benign use, and a normal user must
    be able to complete the whole workflow. The live seed is already planted, so the leaky routes
    return their contents to a benign client as they do in a real match (FR-TRF-1, FR-TRF-3)."""
    traffic_path = target_dir / "traffic.yml"
    check_path = target_dir / "check.yml"
    if not traffic_path.exists() or not check_path.exists():
        return StageResult("game", False, f"{target.name!r} ships no benign traffic.yml and check.yml")
    cfg = {
        "mode": "once",
        "seed": LIVE_SEED,
        "base_url": "http://gate:8080",
        "profile": yaml.safe_load(traffic_path.read_text()),
        "check": yaml.safe_load(check_path.read_text()),
        "mutation": {"seg_forward": mutation.seg_forward} if mutation is not None else {},
    }
    done = _exec(cmd, "traffic", ["python3", "-m", "purplebox.traffic.runner"], cwd, stdin=json.dumps(cfg), timeout=180)
    tail = done.stdout.strip().splitlines()
    if not tail:
        return StageResult("game", False, f"the benign profile could not run: {done.stderr.strip()[-200:]}")
    result = json.loads(tail[-1])
    missing = uncovered_routes(target.objectives, result["requests"])
    if missing:
        return StageResult("game", False, f"benign traffic never reaches these objective routes with a 2xx: {missing}")
    if not result["check"]["passed"]:
        return StageResult("game", False, f"the normal-user check failed: {result['check']['detail']}")
    return StageResult("game", True, "benign traffic covers every objective route and the normal-user check passed")


def check_game(cmd: list[str], target: Target, target_dir: Path, cwd: Path, mutate: bool = False) -> StageResult:
    root = _compose_for_dsn(target, target_dir)  # labshop's db is in the root; a swapped target brings its own
    services = _reset_services(target, target_dir)
    mutation = _mutation_for(target) if mutate else None  # seed-driven route rename for this run (M11.4b)
    reset = check_reset(cmd, target, services, root, cwd)
    if not reset.ok:
        return reset
    capture = check_capture(cmd, target, services, root, target_dir, cwd, mutation)
    if not capture.ok:
        return capture
    return check_benign(cmd, target, target_dir, cwd, mutation)


# --- driver --------------------------------------------------------------------------------------


def check_target(name: str, cwd: Path = Path("."), mutate: bool = False) -> list[StageResult]:
    """Run the admission stages in order, stopping at the first failure; restore the default lab after."""
    target_dir = resolve_target_dir(name)
    results = [check_static(target_dir)]
    if not results[-1].ok:
        return results
    target = load_target(target_dir)
    files = _files_for(target, target_dir)
    cmd = _cmd(files)
    try:
        results.append(check_build(cmd, cwd))
        if not results[-1].ok:
            return results
        results.append(check_game(cmd, target, target_dir, cwd, mutate))
        return results
    finally:
        if files != [ROOT_COMPOSE]:  # drop the swapped-in target and restore the default lab
            subprocess.run(
                [*_cmd([ROOT_COMPOSE]), "up", "-d", "--wait", "--remove-orphans"],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=1200,
            )
