"""Restart a target container through the socket proxy, refusing anything that is not a target.

M2.5: the controller reaches a docker-socket-proxy that exposes only the containers API. This code
is the finer guard: it inspects a container's labels and restarts it only when it carries
purplebox.role=target (FR-LAB-4), and issues only list, inspect and restart. A refusal is written to
the audit log with kind refused_reset.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from purplebox.core.audit import AuditLog

PROXY_URL = os.environ.get("DOCKER_PROXY_URL", "http://docker-socket-proxy:2375")
ROLE_LABEL = "purplebox.role"
TARGET_ROLE = "target"


class ResetRefused(Exception):
    """Raised when asked to restart a container that is not a target."""

    kind = "refused_reset"


def _labels(client: httpx.Client, container: str) -> dict[str, str]:
    response = client.get(f"/containers/{container}/json")
    response.raise_for_status()
    config = response.json().get("Config") or {}
    return config.get("Labels") or {}


def list_targets(service: str, *, project: str = "purplebox", base_url: str = PROXY_URL) -> list[str]:
    """Container ids for a compose service that carries purplebox.role=target, via the socket proxy.
    The three labels together name exactly this lab's target-role container for the service, so the
    in-container match loop (M6.6) finds what to restart without a docker CLI or `docker compose ps`."""
    filters = json.dumps(
        {
            "label": [
                f"{ROLE_LABEL}={TARGET_ROLE}",
                f"com.docker.compose.project={project}",
                f"com.docker.compose.service={service}",
            ]
        }
    )
    with httpx.Client(base_url=base_url, timeout=20.0) as client:
        response = client.get("/containers/json", params={"all": "true", "filters": filters})
        response.raise_for_status()
        return [str(c["Id"]) for c in response.json()]


def restart_target(container: str, *, base_url: str = PROXY_URL, audit: AuditLog | None = None) -> None:
    """Restart the container if it is a target; otherwise log a refusal and raise ResetRefused."""
    with httpx.Client(base_url=base_url, timeout=20.0) as client:
        labels = _labels(client, container)
        if labels.get(ROLE_LABEL) != TARGET_ROLE:
            if audit is not None:
                audit.write("controller", ResetRefused.kind, {"container": container, "role": labels.get(ROLE_LABEL)})
            raise ResetRefused(f"{container} is not a target ({ROLE_LABEL}={labels.get(ROLE_LABEL)!r})")
        client.post(f"/containers/{container}/restart").raise_for_status()


def wait_healthy(container: str, *, base_url: str = PROXY_URL, timeout: float = 60.0) -> bool:
    """Wait until the container reports healthy (or running, if it declares no health check)."""
    deadline = time.time() + timeout
    with httpx.Client(base_url=base_url, timeout=10.0) as client:
        while time.time() < deadline:
            state = client.get(f"/containers/{container}/json").json().get("State") or {}
            status = (state.get("Health") or {}).get("Status")
            if status == "healthy" or (status is None and state.get("Running")):
                return True
            time.sleep(1.0)
    return False


def _main() -> int:
    from purplebox.core.audit import AuditLog

    container = sys.argv[1]
    audit = AuditLog("/tmp/reset-audit.jsonl")
    try:
        restart_target(container, audit=audit)
    except ResetRefused as refused:
        print(json.dumps({"result": "refused", "kind": ResetRefused.kind, "message": str(refused)}))
        return 0
    healthy = wait_healthy(container)
    print(json.dumps({"result": "restarted", "healthy": healthy}))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
