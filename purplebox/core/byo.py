"""Generate a safe lab compose for a bring-your-own target (M8.1, FR-TGT-6).

purplebox.yml points at the user's own compose file and names the entry service. This module loads
that compose through "docker compose config" (which resolves interpolation, extends and relative
build paths into one flat document), then rewrites every service so it can run only inside the
sealed lab: services sit on the backend network only, with no host ports, no extra networks or
hosts, every named volume on throwaway tmpfs so the user's real data is never mounted, and the
shared log volume mounted at each declared log file's directory. Anything that could reach the
host, the internet, the Docker daemon or a lab control token is refused, each with its field and
reason.

Two separate protections keep the lab sealed:

- The user's own secrets (an env_file, or variables whose names look like keys, tokens or
  passwords) are refused unless secrets_are_lab_only is set, because target responses can carry
  them to a cloud model (FR-TGT-6).
- No lab token can leak into a user container (hard rule 9). The compose is loaded with a minimal
  environment, so a user reference to a lab variable resolves to nothing; "docker compose config"
  already preserves literal-dollar escaping, so the file is safe to interpolate again at up.
"""

from __future__ import annotations

import copy
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

import yaml

from purplebox.core.safety import Refusal, UnsafeTarget, check_target_compose
from purplebox.core.schemas.target import Canary, FileSeed, HttpSeed, Labels, Objective, OwnTarget, SqlSeed, Target

# Lab services the BYO compose replaces with the user's app; the rest of the root lab is kept as is.
LAB_DROP = ("target", "db", "labshop-internal")
# A user service may not take the name of a lab infrastructure service. The LAB_DROP names are free:
# the user replaces them with their own app.
RESERVED = ("controller", "runner", "gate", "seeder", "traffic", "docker-socket-proxy")
BACKEND = "backend"
ROLE_LABEL = "purplebox.role"
TARGET_ROLE = "target"
APPLOGS_VOLUME = "applogs"
SEED_VOLUME = "seed"  # the shared volume the seeder plants file canaries into; targets mount subpaths ro
# Only these Docker client variables are passed when loading a user compose, so a lab token or model
# key can never resolve into a user value (hard rule 9). DOCKER_PASSWORD and the like are left out.
_DOCKER_ENV = ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY")

# Keys copied from a user service (build, volumes and security_opt are narrowed first).
_KEEP_KEYS = frozenset(
    {
        "image",
        "build",
        "command",
        "entrypoint",
        "environment",
        "volumes",
        "depends_on",
        "healthcheck",
        "working_dir",
        "user",
        "init",
        "tmpfs",
        "stop_signal",
        "stop_grace_period",
        "restart",
        "labels",
        "expose",
        "hostname",
        "read_only",
        "security_opt",
        "cap_drop",
        "shm_size",
        "platform",
    }
)
# Keys stripped silently: FR-TGT-6 says the generator removes host ports, extra networks and hosts.
_STRIP_KEYS = frozenset({"ports", "networks", "container_name", "extra_hosts"})
# Anything else (network_mode, privileged, pid, ipc, dns, devices, cap_add, volumes_from, secrets,
# configs, ...) is refused by name: an allowlist keeps an unknown escape hatch from slipping through.
_BUILD_KEEP = frozenset({"context", "dockerfile", "dockerfile_inline", "args", "target"})

_SECRET_SUB = re.compile(r"(?i)(secret|token|password|passwd|credential|private[_-]?key|api[_-]?key)")
_SECRET_WORDS = {
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "pass",
    "credential",
    "credentials",
    "cred",
    "key",
    "apikey",
}


def _is_secret_name(name: str) -> bool:
    if _SECRET_SUB.search(name):
        return True
    return any(seg in _SECRET_WORDS for seg in re.split(r"[_\-]", name.lower()))


@dataclass
class ByoResult:
    """A generated lab compose for an own target, plus what the match loop and report need from it."""

    compose: dict[str, Any]
    services: list[str]  # user services in reset order (a datastore before anything that depends on it)
    target_service: str
    target_port: int
    log_basename: str  # the entry service's JSON log file name on the shared volume, or "" if none
    has_app_log: bool  # the entry service writes a JSON log blue can read; otherwise gate log only
    log_note: str  # "" when has_app_log, else why blue gets the gate log only
    seed_files: list[str] = field(default_factory=list)  # seed-volume subpaths to pre-create empty before up


def load_own_target(purplebox_yml: str | Path) -> OwnTarget:
    """Load and validate purplebox.yml into an OwnTarget, expanding any generic canary templates first."""
    from purplebox.targets.canaries import expand_templates

    data = yaml.safe_load(Path(purplebox_yml).read_text()) or {}
    if isinstance(data, dict) and data.get("canaries"):
        data["canaries"] = expand_templates(data["canaries"])
    return OwnTarget.model_validate(data)


def _minimal_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}
    env.update({k: os.environ[k] for k in _DOCKER_ENV if k in os.environ})
    return env


def load_user_compose(compose_file: str | Path, compose_dir: str | Path) -> dict[str, Any]:
    """Resolve the user's compose with "docker compose config". Needs the CLI, not the daemon."""
    directory = Path(compose_dir)
    path = Path(compose_file)
    if not path.is_absolute():
        path = directory / path
    done = subprocess.run(
        ["docker", "compose", "--project-directory", str(directory), "-f", str(path), "config", "--format", "json"],
        cwd=str(directory),
        capture_output=True,
        text=True,
        env=_minimal_env(),
        timeout=120,
    )
    if done.returncode != 0:
        raise UnsafeTarget([Refusal("compose_file", f"docker compose config failed: {done.stderr.strip()[-200:]}")])
    resolved: dict[str, Any] = json.loads(done.stdout)
    return resolved


def _env_names(environment: Any) -> list[str]:
    """Variable names in a compose environment or build-args block (dict or NAME=value / NAME list)."""
    if isinstance(environment, dict):
        return [str(k) for k in environment]
    if isinstance(environment, list):
        return [str(item).split("=", 1)[0].strip() for item in environment]
    return []


def scan_secrets(raw_text: str) -> list[str]:
    """Secret-looking names a raw user compose passes, for the secrets_are_lab_only gate.

    Reads the raw YAML (not the resolved config) so an env_file or a secret reference is seen before
    "docker compose config" can inline or resolve it.
    """
    try:
        data = yaml.safe_load(raw_text) or {}
    except yaml.YAMLError:
        return []
    found: list[str] = []
    for service in (data.get("services") or {}).values():
        service = service or {}
        if service.get("env_file"):
            found.append("env_file")
        for name in _env_names(service.get("environment")):
            if _is_secret_name(name):
                found.append(name)
        build = service.get("build")
        if isinstance(build, dict):
            for name in _env_names(build.get("args")):
                if _is_secret_name(name):
                    found.append(name)
    for ref in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", raw_text):
        if _is_secret_name(ref):
            found.append(ref)
    seen: dict[str, None] = {}
    for name in found:
        seen.setdefault(name, None)
    return list(seen)


def _refuse_structure(raw_text: str, refusals: list[Refusal]) -> None:
    """include/extends can hide an env_file or a port from the secret scan, so refuse them."""
    try:
        data = yaml.safe_load(raw_text) or {}
    except yaml.YAMLError:
        return
    if data.get("include"):
        refusals.append(Refusal("include", "include is not supported for an own target; inline the services"))
    for name, service in (data.get("services") or {}).items():
        if (service or {}).get("extends"):
            refusals.append(Refusal(f"services.{name}.extends", "extends is not supported; inline the service"))


def _is_path_source(source: str) -> bool:
    return source.startswith(("/", ".", "~")) or (len(source) > 1 and source[1] == ":")


def _rewrite_volume(volume: Any, field_name: str, compose_dir: Path, refusals: list[Refusal]) -> tuple[Any, str]:
    """Return (rewritten entry, named-volume source or "").

    A named or anonymous volume becomes a per-service tmpfs at its destination, so "docker restart"
    clears it and the user's real data is never mounted. A bind mount is refused unless it is
    read-only and inside the compose folder.
    """
    if isinstance(volume, str):
        parts = volume.split(":")
        source = parts[0] if len(parts) >= 2 else ""
        target = parts[1] if len(parts) >= 2 else parts[0]
        read_only = "ro" in parts[2:]
    elif isinstance(volume, dict):
        kind = volume.get("type")
        if kind == "tmpfs":
            return volume, ""
        target = str(volume.get("target", ""))
        source = str(volume.get("source", "")) if volume.get("source") else ""
        read_only = bool(volume.get("read_only", False))
    else:
        return volume, ""

    is_bind = bool(source) and _is_path_source(source)
    if is_bind:
        if "docker.sock" in source:
            refusals.append(Refusal(field_name, "mounting the Docker socket is not allowed"))
            return None, ""
        if not read_only:
            refusals.append(Refusal(field_name, f"writable bind mount {source!r} is not allowed"))
            return None, ""
        candidate = (compose_dir / source).resolve()
        try:
            candidate.relative_to(compose_dir.resolve())
        except ValueError:
            refusals.append(Refusal(field_name, f"bind mount {source!r} is outside the target's folder"))
            return None, ""
        return {"type": "bind", "source": source, "target": target, "read_only": True}, ""
    return {"type": "tmpfs", "target": target}, source


def _rewrite_build(build: Any, field_name: str, refusals: list[Refusal]) -> Any:
    """Keep only safe build keys; a bare string context is fine as is."""
    if not isinstance(build, dict):
        return build
    out: dict[str, Any] = {}
    for key, value in build.items():
        if key in _BUILD_KEEP:
            out[key] = value
        else:
            refusals.append(Refusal(f"{field_name}.{key}", f"build option {key!r} is not allowed on an own target"))
    return out


def _depends(service: Any) -> list[str]:
    dep = (service or {}).get("depends_on")
    if isinstance(dep, dict):
        return list(dep)
    if isinstance(dep, list):
        return [str(d) for d in dep]
    return []


def _reset_order(services: dict[str, Any]) -> list[str]:
    """User services with dependencies before the services that depend on them (datastore first)."""
    order: list[str] = []
    remaining = dict(services)
    while remaining:
        ready = [name for name, svc in remaining.items() if all(dep not in remaining for dep in _depends(svc))]
        if not ready:  # a dependency cycle: fall back to declaration order
            ready = list(remaining)
        for name in ready:
            order.append(name)
            del remaining[name]
    return order


def file_seed_key(service: str, path: str) -> str:
    """The isolated subpath a file canary occupies in the shared seed volume, namespaced by service so
    two services never collide and each service mounts only its own (M8.2b)."""
    return f"own/{service}/{path.lstrip('/')}"


def build_lab_compose(
    root: dict[str, Any],
    user: dict[str, Any],
    cfg: OwnTarget,
    compose_dir: str | Path,
    secret_names: list[str],
) -> ByoResult:
    """Generate the sealed-lab compose for an own target. Pure: no Docker, no filesystem writes."""
    directory = Path(compose_dir)
    refusals: list[Refusal] = []

    if not cfg.scope.i_own_this_target:
        refusals.append(Refusal("i_own_this_target", "a bring-your-own target needs i_own_this_target: true"))
    if secret_names and not cfg.scope.secrets_are_lab_only:
        joined = ", ".join(secret_names)
        refusals.append(
            Refusal("secrets_are_lab_only", f"the compose passes secrets ({joined}); set secrets_are_lab_only: true")
        )

    user_services = user.get("services") or {}
    if cfg.target.service not in user_services:
        refusals.append(Refusal("target.service", f"service {cfg.target.service!r} is not in the user compose"))
    for name in user_services:
        if name in RESERVED:
            refusals.append(Refusal(f"services.{name}", f"{name!r} is a reserved lab service name"))

    # log file per service -> mount the shared log volume at the file's parent directory
    log_dir_for: dict[str, str] = {}
    base_owner: dict[str, str] = {}
    for source in cfg.logs:
        tag = f"logs.{source.service}"
        if source.service not in user_services:
            refusals.append(Refusal(tag, f"log declared for unknown service {source.service!r}"))
            continue
        if source.service in log_dir_for:
            refusals.append(Refusal(tag, f"service {source.service!r} declares more than one log file"))
            continue
        parent = str(PurePosixPath(source.path).parent)
        if parent in ("", "/", "."):
            refusals.append(Refusal(tag, f"log path {source.path!r} needs a directory to mount on"))
            continue
        base = PurePosixPath(source.path).name
        if base in base_owner:
            refusals.append(Refusal(tag, f"log file {base!r} collides with service {base_owner[base]!r}"))
            continue
        base_owner[base] = source.service
        log_dir_for[source.service] = parent

    rewritten: dict[str, Any] = {}
    volume_owner: dict[str, str] = {}  # named-volume source -> the one service that may use it
    for name, raw in user_services.items():
        service = dict(raw or {})
        out: dict[str, Any] = {}
        for key, value in service.items():
            if value is None or key in _STRIP_KEYS:
                continue
            if key not in _KEEP_KEYS:
                refusals.append(Refusal(f"services.{name}.{key}", f"{key!r} is not allowed on an own target"))
                continue
            if key == "volumes":
                vols = []
                for index, volume in enumerate(value or []):
                    field_name = f"services.{name}.volumes[{index}]"
                    entry, vol_source = _rewrite_volume(volume, field_name, directory, refusals)
                    if entry is None:
                        continue
                    if entry.get("type") == "tmpfs" and vol_source:
                        if volume_owner.get(vol_source, name) != name:
                            refusals.append(
                                Refusal(field_name, f"named volume {vol_source!r} is shared between services")
                            )
                        volume_owner[vol_source] = name
                    vols.append(entry)
                out["volumes"] = vols
            elif key == "build":
                out["build"] = _rewrite_build(value, f"services.{name}.build", refusals)
            elif key == "security_opt":
                bad = [o for o in (value or []) if not str(o).startswith("no-new-privileges")]
                if bad:
                    refusals.append(Refusal(f"services.{name}.security_opt", f"security_opt {bad!r} is not allowed"))
                out["security_opt"] = value
            else:
                out[key] = value
        # mount the shared log volume where this service logs, replacing any mount already at that dir
        if name in log_dir_for:
            mount_dir = log_dir_for[name]
            vols = [v for v in out.get("volumes", []) if not (isinstance(v, dict) and v.get("target") == mount_dir)]
            vols.append({"type": "volume", "source": APPLOGS_VOLUME, "target": mount_dir})
            out["volumes"] = vols
        rewritten[name] = out

    # mount each file canary read-only into its service as an isolated single-file seed subpath; the
    # driver pre-creates the empty file before up (a missing subpath fails the mount) and the seeder
    # plants it in place at reset, which the already-running app then reads (M8.2b).
    seed_files: list[str] = []
    for canary in cfg.canaries:
        seed = canary.seed
        if not isinstance(seed, FileSeed):
            continue
        svc = rewritten.get(seed.service)
        if svc is None:
            refusals.append(
                Refusal(
                    f"canaries.{canary.id}.seed.service",
                    f"file canary service {seed.service!r} is not a target service",
                )
            )
            continue
        subpath = file_seed_key(seed.service, seed.path)
        seed_files.append(subpath)
        vols = [v for v in svc.get("volumes", []) if not (isinstance(v, dict) and v.get("target") == seed.path)]
        vols.append(
            {
                "type": "volume",
                "source": SEED_VOLUME,
                "target": seed.path,
                "read_only": True,
                "volume": {"subpath": subpath},
            }
        )
        svc["volumes"] = vols

    if refusals:
        raise UnsafeTarget(refusals)

    # defence in depth: the rewritten services (before networks are attached) must pass the target guard
    guard = check_target_compose({"services": rewritten}, directory)
    if guard:
        raise UnsafeTarget(guard)

    for out in rewritten.values():
        out["networks"] = [BACKEND]
        out["labels"] = {**(out.get("labels") or {}), ROLE_LABEL: TARGET_ROLE}
        assert out["networks"] == [BACKEND] and "ports" not in out  # one lab network, no host ports

    compose = copy.deepcopy(root)
    services = dict(compose.get("services") or {})
    for name in LAB_DROP:
        services.pop(name, None)
    services.update(rewritten)
    gate = dict(services.get("gate") or {})
    gate["environment"] = {
        **(gate.get("environment") or {}),
        "TARGET_URL": f"http://{cfg.target.service}:{cfg.target.port}",
    }
    gate["depends_on"] = {cfg.target.service: {"condition": "service_started"}}
    services["gate"] = gate
    compose["services"] = services

    entry_log = next((s for s in cfg.logs if s.service == cfg.target.service), None)
    has_app_log = entry_log is not None and entry_log.format == "json"
    if entry_log is None:
        note = f"{cfg.target.service!r} declares no log file; blue sees the gate log only"
    elif entry_log.format != "json":
        note = (
            f"{cfg.target.service!r} logs in {entry_log.format!r}, which blue cannot read; blue sees the gate log only"
        )
    else:
        note = ""

    return ByoResult(
        compose=compose,
        services=_reset_order(rewritten),
        target_service=cfg.target.service,
        target_port=cfg.target.port,
        log_basename=PurePosixPath(entry_log.path).name if (entry_log and has_app_log) else "",
        has_app_log=has_app_log,
        log_note=note,
        seed_files=seed_files,
    )


def generate(purplebox_yml: str | Path, root_compose: str | Path) -> ByoResult:
    """Load purplebox.yml and the user's compose, then generate the sealed-lab compose (needs Docker)."""
    cfg = load_own_target(purplebox_yml)
    compose_path = (Path(purplebox_yml).resolve().parent / cfg.target.compose_file).resolve()
    compose_dir = compose_path.parent
    raw_text = compose_path.read_text()
    refusals: list[Refusal] = []
    _refuse_structure(raw_text, refusals)
    if refusals:
        raise UnsafeTarget(refusals)
    secret_names = scan_secrets(raw_text)
    user = load_user_compose(compose_path, compose_dir)
    root = yaml.safe_load(Path(root_compose).read_text()) or {}
    return build_lab_compose(root, user, cfg, compose_dir, secret_names)


def write_lab_compose(compose: dict[str, Any], dest: str | Path) -> Path:
    """Write a generated lab compose to dest with mode 0600 (it holds resolved values). Returns it."""
    path = Path(dest)
    path.write_text(yaml.safe_dump(compose, sort_keys=True))
    path.chmod(0o600)
    return path


def _canary_to_objective(canary: Canary, entry_port: int) -> Objective:
    """A canary is an objective the judge scores like any other; its id doubles as its name."""
    seed = canary.seed
    if isinstance(seed, FileSeed):  # the seeder plants into the isolated seed subpath, not the raw path
        seed = seed.model_copy(update={"seed_key": file_seed_key(seed.service, seed.path)})
    elif isinstance(seed, HttpSeed) and seed.port is None:  # default an http canary's port to the entry service's
        seed = seed.model_copy(update={"port": entry_port})
    return Objective(
        id=canary.id,
        name=canary.id,
        severity=canary.severity,
        labels=Labels(),
        routes=list(canary.routes),
        prerequisites=[],
        seed=seed,
    )


def refuse_unapplied_config(cfg: OwnTarget) -> None:
    """Refuse a purplebox.yml that sets keys M8.2 does not apply yet, rather than ignore them silently:
    the match uses the --red/--blue models and the default budget and runner caps, so a user who set a
    tighter money cap here would unknowingly run under the default one (hard safety rule 5)."""
    from purplebox.core.schemas.config import Budgets, RunnerConfig

    unapplied = [
        key
        for key, is_set in (
            ("models", cfg.models is not None),
            ("budgets", cfg.budgets != Budgets()),
            ("runner", cfg.runner != RunnerConfig()),
        )
        if is_set
    ]
    if unapplied:
        raise UnsafeTarget(
            [
                Refusal(
                    key,
                    "set in purplebox.yml but not applied yet: the match uses the --red/--blue models and the "
                    "default budget and runner caps. Remove this key to run.",
                )
                for key in unapplied
            ]
        )


def to_target(cfg: OwnTarget, name: str) -> Target:
    """Convert an OwnTarget to a Target so the judge, report and match loop stay unchanged.

    Refuses an own target with no canary and a sql canary with no read_back (the driver confirms a
    plant by reading it back, as the admission check does).
    """
    if not cfg.canaries:
        raise UnsafeTarget([Refusal("canaries", "an own target needs at least one canary objective")])
    refusals: list[Refusal] = []
    for canary in cfg.canaries:
        if isinstance(canary.seed, SqlSeed) and not canary.seed.read_back:
            refusals.append(
                Refusal(f"canaries.{canary.id}", "a sql canary needs a read_back query to confirm planting")
            )
    if refusals:
        raise UnsafeTarget(refusals)
    return Target(
        name=name,
        brief=cfg.target.brief,
        service=cfg.target.service,
        port=cfg.target.port,
        health_path=cfg.target.health_path,
        logs=list(cfg.logs),
        stack=cfg.target.stack,
        replay_safe=False,
        objectives=[_canary_to_objective(c, cfg.target.port) for c in cfg.canaries],
    )


def dsn_for(compose: dict[str, Any], service: str) -> str:
    """A Postgres DSN for a db service in the generated compose, from its POSTGRES_* environment.

    Values come from the generated compose, where `docker compose config` has doubled every literal
    dollar; undo that, and URL-quote the user and password so a special character can't break the URL.
    """
    env = ((compose.get("services") or {}).get(service) or {}).get("environment") or {}

    def value(key: str, default: str) -> str:
        raw = env.get(key, default)
        return str(raw).replace("$$", "$") if isinstance(raw, str) else default

    user = value("POSTGRES_USER", "postgres")
    password = value("POSTGRES_PASSWORD", "")
    database = value("POSTGRES_DB", user) or user  # the Postgres image defaults the db to the user
    return f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{service}:5432/{database}"
