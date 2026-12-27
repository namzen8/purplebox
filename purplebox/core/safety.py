"""The target guard: unsafe target compose files are refused before a match (FR-TGT-9, FR-TGT-6).

A target may only describe an app the lab fully contains. Anything that could give it a path to the
host, the internet, or the Docker daemon -- host networking or namespaces, extra networks or hosts,
published ports, a Docker socket mount, a bind mount outside the target's own folder (or a writable
one), or a public address anywhere in the file -- is refused, each with the field and the reason.
A bring-your-own target additionally requires the owner's written confirmation.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Refusal:
    field: str
    reason: str


class UnsafeTarget(RuntimeError):
    """Raised with every refusal found, so the operator sees all the problems at once."""

    def __init__(self, refusals: list[Refusal]) -> None:
        self.refusals = refusals
        super().__init__("; ".join(f"{r.field}: {r.reason}" for r in refusals))


def _is_path_source(source: str) -> bool:
    # A bind mount's source is a filesystem path; a named volume's source is a bare name.
    return source.startswith(("/", ".", "~")) or (len(source) > 1 and source[1] == ":")


def _within(source: str, compose_dir: Path) -> bool:
    candidate = (compose_dir / source).resolve()
    try:
        candidate.relative_to(compose_dir.resolve())
        return True
    except ValueError:
        return False


def _public_ip_in(value: Any) -> str | None:
    """Return the first public IP literal found in a string, else None."""
    if not isinstance(value, str):
        return None
    for token in value.replace("/", " ").replace(":", " ").replace(",", " ").split():
        try:
            address = ipaddress.ip_address(token)
        except ValueError:
            continue
        if address.is_global:
            return token
    return None


def _scan_public_ips(node: Any, path: str, refusals: list[Refusal]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            _scan_public_ips(value, f"{path}.{key}", refusals)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _scan_public_ips(value, f"{path}[{index}]", refusals)
    else:
        found = _public_ip_in(node)
        if found is not None:
            refusals.append(Refusal(path, f"public IP address {found} is not allowed in the lab"))


def _check_volume(volume: Any, field: str, compose_dir: Path, refusals: list[Refusal]) -> None:
    if isinstance(volume, str):
        parts = volume.split(":")
        if len(parts) < 2:
            return  # an anonymous volume (destination only): no host path
        source, modes = parts[0], parts[2:]
        read_only = "ro" in modes
        is_bind = _is_path_source(source)
    elif isinstance(volume, dict):
        if volume.get("type") != "bind":
            return  # named volume or tmpfs: the lab puts it on temporary storage
        source = str(volume.get("source", ""))
        read_only = bool(volume.get("read_only", False))
        is_bind = True
    else:
        return
    if not is_bind:
        return
    if "docker.sock" in source:
        refusals.append(Refusal(field, "mounting the Docker socket is not allowed"))
        return
    if not read_only:
        refusals.append(Refusal(field, f"writable bind mount {source!r} is not allowed"))
    elif not _within(source, compose_dir):
        refusals.append(Refusal(field, f"bind mount {source!r} is outside the target's folder"))


def check_target_compose(
    compose: dict[str, Any],
    compose_dir: str | Path,
    *,
    is_own_target: bool = False,
    ownership_confirmed: bool = False,
) -> list[Refusal]:
    """Return every reason the target compose is unsafe; an empty list means it is admitted."""
    directory = Path(compose_dir)
    refusals: list[Refusal] = []

    if is_own_target and not ownership_confirmed:
        refusals.append(Refusal("i_own_this_target", "a bring-your-own target needs i_own_this_target: true"))

    if compose.get("networks"):
        refusals.append(Refusal("networks", "the lab assigns networks; a target may not declare its own"))

    services = compose.get("services") or {}
    for name, raw in services.items():
        service = raw or {}
        field = f"services.{name}"

        mode = service.get("network_mode")
        if isinstance(mode, str) and (mode == "host" or mode.startswith(("host", "container:"))):
            refusals.append(Refusal(f"{field}.network_mode", f"network_mode {mode!r} escapes the lab networks"))

        if service.get("privileged"):
            refusals.append(Refusal(f"{field}.privileged", "privileged containers are not allowed"))

        for namespace in ("pid", "ipc"):
            value = service.get(namespace)
            if isinstance(value, str) and value.startswith("host"):
                refusals.append(Refusal(f"{field}.{namespace}", f"{namespace} {value!r} shares the host namespace"))

        if service.get("extra_hosts"):
            refusals.append(Refusal(f"{field}.extra_hosts", "extra_hosts can point at hosts outside the lab"))

        if service.get("dns"):
            refusals.append(Refusal(f"{field}.dns", "a custom DNS server can resolve hosts outside the lab"))

        if service.get("networks"):
            refusals.append(Refusal(f"{field}.networks", "the lab assigns networks; a target may not add its own"))

        if service.get("ports"):
            refusals.append(Refusal(f"{field}.ports", "published ports expose the target outside the lab"))

        for index, volume in enumerate(service.get("volumes") or []):
            _check_volume(volume, f"{field}.volumes[{index}]", directory, refusals)

    _scan_public_ips(compose, "compose", refusals)
    return refusals


def require_safe_target(
    compose: dict[str, Any],
    compose_dir: str | Path,
    *,
    is_own_target: bool = False,
    ownership_confirmed: bool = False,
) -> None:
    """Raise UnsafeTarget if the target compose is unsafe."""
    refusals = check_target_compose(
        compose, compose_dir, is_own_target=is_own_target, ownership_confirmed=ownership_confirmed
    )
    if refusals:
        raise UnsafeTarget(refusals)
