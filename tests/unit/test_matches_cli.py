"""The matches CLI inspects stored run folders (FR-CLI-1, REQUIREMENTS section 8): list, show, replay."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from purplebox.cli import app
from purplebox.core.exit_codes import SUCCESS, USER_ERROR

runner = CliRunner()


def _make_run(runs: Path, match_id: str) -> None:
    run = runs / match_id
    run.mkdir(parents=True)
    (run / "match.json").write_text(
        json.dumps(
            {
                "match_id": match_id,
                "mode": "full",
                "status": "complete",
                "target": "labshop",
                "started": "2026-12-27T00:00:00+00:00",
            }
        )
    )
    (run / "verdicts.json").write_text(
        json.dumps(
            {
                "blue_score": 0.0,
                "red_score": 0.12,
                "verdicts": [{"objective_id": "config-secret", "outcome": "exploited_undetected", "credit": 0.0}],
            }
        )
    )
    (run / "steps.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"turn": 0, "side": "red", "tool": "http_request", "intent": "probe config"}),
                json.dumps({"turn": 1, "side": "red", "tool": "submit_flag", "intent": "submit"}),
                json.dumps({"turn": 1, "side": "blue", "tool": "logs_tail", "intent": "read logs"}),
            ]
        )
    )


def test_matches_list_shows_stored_matches(tmp_path):
    runs = tmp_path / "runs"
    _make_run(runs, "labshop-s1-aaaa")
    result = runner.invoke(app, ["matches", "list", "--runs-dir", str(runs)])
    assert result.exit_code == SUCCESS
    assert "labshop-s1-aaaa" in result.output
    assert "1 match(es)" in result.output


def test_matches_show_prints_meta_and_verdicts(tmp_path):
    runs = tmp_path / "runs"
    _make_run(runs, "labshop-s1-aaaa")
    result = runner.invoke(app, ["matches", "show", "labshop-s1-aaaa", "--runs-dir", str(runs)])
    assert result.exit_code == SUCCESS
    assert "blue_score=0.0 red_score=0.12" in result.output
    assert "config-secret" in result.output


def test_matches_show_missing_is_a_user_error(tmp_path):
    result = runner.invoke(app, ["matches", "show", "nope", "--runs-dir", str(tmp_path)])
    assert result.exit_code == USER_ERROR


def test_matches_replay_prints_steps_in_order(tmp_path):
    runs = tmp_path / "runs"
    _make_run(runs, "labshop-s1-aaaa")
    result = runner.invoke(app, ["matches", "replay", "labshop-s1-aaaa", "--runs-dir", str(runs)])
    assert result.exit_code == SUCCESS
    lines = [line for line in result.output.splitlines() if line.startswith("[")]
    assert lines[0] == "[0] red http_request — probe config"
    assert "3 step(s)" in result.output
