"""ensure_env adds missing lab tokens and keeps the ones already there."""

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
