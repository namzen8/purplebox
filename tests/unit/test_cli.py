from typer.testing import CliRunner

from purplebox.cli import app
from purplebox.core.exit_codes import SAFETY_REFUSAL, SUCCESS, USER_ERROR

runner = CliRunner()

GROUPS = (
    "up",
    "down",
    "preflight",
    "match",
    "matches",
    "arena",
    "leaderboard",
    "targets",
    "knowledge",
    "models",
    "mcp",
    "schema",
)


def test_help_lists_every_command_group():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == SUCCESS
    for group in GROUPS:
        assert group in result.output


def test_an_unimplemented_command_says_so_and_exits_one():
    result = runner.invoke(app, ["knowledge", "sync"])
    assert result.exit_code == USER_ERROR
    assert "not implemented yet" in result.output


def test_mcp_rejects_an_unknown_role():
    # mcp --role red|blue is implemented (M12.1); an unknown role is a user error, checked before the
    # command would hand off to the in-container server.
    result = runner.invoke(app, ["mcp", "--role", "purple"])
    assert result.exit_code == USER_ERROR
    assert "role must be red or blue" in result.output


def test_arena_run_needs_models():
    result = runner.invoke(app, ["arena", "run"])
    assert result.exit_code == USER_ERROR
    assert "--red and --blue" in result.output


def test_exit_codes_match_the_requirement():
    assert (SUCCESS, USER_ERROR, SAFETY_REFUSAL) == (0, 1, 2)
