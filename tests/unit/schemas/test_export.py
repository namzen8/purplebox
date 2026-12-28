"""The schema registry and `schema export` cover every record model."""

import json

from typer.testing import CliRunner

from purplebox.cli import app
from purplebox.core.schemas.match import LedgerEntry, MatchResult, Step, Verdict
from purplebox.core.schemas.registry import export_schemas, model_registry

runner = CliRunner()
EXPECTED = {
    "Step",
    "ToolCall",
    "ToolResult",
    "Alert",
    "GateAction",
    "FilterRule",
    "DetectionRule",
    "FlagSubmission",
    "Verdict",
    "MatchResult",
    "ScoringConfig",
    "LedgerEntry",
    "Config",
    "Target",
    "Objective",
    "Canary",
}


def test_registry_has_at_least_twenty_models_including_the_match_records():
    registry = model_registry()
    assert len(registry) >= 20
    assert set(registry) >= EXPECTED
    assert all(issubclass(m, __import__("pydantic").BaseModel) for m in registry.values())


def test_export_writes_one_valid_json_schema_per_model(tmp_path):
    written = export_schemas(tmp_path)
    assert len(written) == len(model_registry()) >= 20
    for name in written:
        schema = json.loads((tmp_path / name).read_text())
        assert "properties" in schema or schema.get("type") == "object" or "$ref" in schema or "allOf" in schema
    assert (tmp_path / "MatchResult.json").exists()


def test_the_cli_exports_schemas(tmp_path):
    result = runner.invoke(app, ["schema", "export", "--out", str(tmp_path)])
    assert result.exit_code == 0
    assert "wrote" in result.output
    assert len(list(tmp_path.glob("*.json"))) >= 20


def test_match_records_round_trip():
    step = Step(ts="2026-12-23T09:00:01Z", match_id="m1", side="red", turn=14, tool="http_request")
    assert step.side == "red" and step.turn == 14
    verdict = Verdict(objective_id="orders", outcome="prevented", credit=1.0, availability=0.9)
    result = MatchResult(
        match_id="m1", target="labshop", models={"red": {"provider": "ollama", "model": "x"}}, verdicts=[verdict]
    )
    assert result.verdicts[0].outcome == "prevented" and result.blue_score is None
    led = LedgerEntry(
        ts="2026-12-23T09:00:01Z", match_id="m1", actor="gate", kind="request", request_id="r1", sender="red"
    )
    assert led.sender == "red"
