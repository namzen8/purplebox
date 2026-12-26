"""The own-target match bundle (M8.2a, FR-TGT-6).

The host generates the sealed compose, brings it up and builds a `Target` from the user's canaries
(so the judge, report and match loop are unchanged). It then hands the controller this bundle over
stdin: the target, the reset order, the per-service Postgres DSNs (which carry passwords, so they
never go in `runs/`, argv or a log) and the report's log note. The in-container run reads it back.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from purplebox.core.schemas.target import Target


@dataclass
class OwnSpec:
    target: Target
    reset_order: list[str]  # datastore first, then the app: the role=target services to restart
    dsns: dict[str, str]  # db service -> Postgres DSN, built from the generated compose
    log_note: str  # "" or why blue sees the gate log only (M8.1a)


def to_json(spec: OwnSpec) -> str:
    return json.dumps(
        {
            "target": json.loads(spec.target.model_dump_json()),
            "reset_order": spec.reset_order,
            "dsns": spec.dsns,
            "log_note": spec.log_note,
        }
    )


def from_json(text: str) -> OwnSpec:
    data = json.loads(text)
    return OwnSpec(
        target=Target.model_validate(data["target"]),
        reset_order=list(data["reset_order"]),
        dsns=dict(data["dsns"]),
        log_note=str(data.get("log_note", "")),
    )


def write_bundle(spec: OwnSpec, path: str | Path) -> Path:
    """Write the bundle to path with mode 0600 (it holds DSN passwords)."""
    target = Path(path)
    target.write_text(to_json(spec))
    target.chmod(0o600)
    return target
