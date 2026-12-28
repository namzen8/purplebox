"""M14.1: the 'purplebox submissions verify' CLI re-verifies submitted run folders (FR-ARN-6)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from purplebox.cli import app
from purplebox.core.exit_codes import SUCCESS, USER_ERROR

runner = CliRunner()

FIXTURE = Path(__file__).parent.parent / "fixtures" / "runs" / "full-match"


def test_verify_accepts_an_honest_submission() -> None:
    result = runner.invoke(app, ["submissions", "verify", str(FIXTURE)])
    assert result.exit_code == SUCCESS
    assert "accepted" in result.stdout
    assert "1/1 accepted" in result.stdout


def test_verify_rejects_a_tampered_submission(tmp_path: Path) -> None:
    run = tmp_path / "full-match"
    shutil.copytree(FIXTURE, run)
    stored = json.loads((run / "verdicts.json").read_text())
    stored["blue_score"] = 1.0
    (run / "verdicts.json").write_text(json.dumps(stored))
    result = runner.invoke(app, ["submissions", "verify", str(run)])
    assert result.exit_code == USER_ERROR
    assert "rejected" in result.stdout
