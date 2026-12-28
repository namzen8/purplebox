"""M6.9: strict confirm / rejudge --strict refuses a replay run (it has no submit_flag steps)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from purplebox.controller.match import strict_confirm


def test_strict_confirm_refuses_a_replay_run(tmp_path: Path) -> None:
    (tmp_path / "match.json").write_text(json.dumps({"target": "labshop", "seed": 1, "replay_of": "rec-1"}))
    with pytest.raises(RuntimeError, match="replay"):
        strict_confirm(tmp_path)
