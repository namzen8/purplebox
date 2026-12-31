"""ensure_env adds missing lab tokens and keeps the ones already there."""

from pathlib import Path

from purplebox.core.lab import LAB_TOKENS, ensure_env


def test_ensure_env_creates_all_tokens_then_keeps_them(tmp_path):
    env = tmp_path / ".env"
    added = ensure_env(env)
    assert set(added) == set(LAB_TOKENS)
    first = env.read_text()
    assert all(f"{name}=" in first for name in LAB_TOKENS)

    # A second run adds nothing and preserves the values.
    assert ensure_env(env) == []
    assert env.read_text() == first


def test_ensure_env_adds_only_the_missing_token(tmp_path):
    env = tmp_path / ".env"
    env.write_text("GATE_CONTROL_TOKEN=keep-me\nUNRELATED=x\n")
    added = ensure_env(env)
    assert "GATE_CONTROL_TOKEN" not in added and set(added) == set(LAB_TOKENS) - {"GATE_CONTROL_TOKEN"}
    text = env.read_text()
    assert "GATE_CONTROL_TOKEN=keep-me" in text and "UNRELATED=x" in text


def test_example_placeholders_are_replaced_with_random_tokens(tmp_path):
    env = tmp_path / ".env"
    env.write_text((Path(__file__).resolve().parents[2] / ".env.example").read_text() + "OPENAI_API_KEY=keep-me\n")
    assert ensure_env(env) == LAB_TOKENS
    text = env.read_text()
    assert "replace-me" not in text
    assert "OPENAI_API_KEY=keep-me" in text
