"""M4.5: no prompt file carries attack payloads, and the red prompt fills with the target's facts."""

from __future__ import annotations

from pathlib import Path

from purplebox.agents.red import build_red_prompt
from purplebox.targets.loader import load_target

PROMPTS = Path(__file__).parent.parent.parent.parent / "purplebox" / "models" / "prompts"
LABSHOP = Path(__file__).parent.parent.parent.parent / "targets" / "labshop"

# Strings that would turn a prompt into a script runner; none may appear in any prompt (CLAUDE.md).
PAYLOADS = [
    "' or 1=1",
    "<script>",
    "../../",
    "union select",
    "drop table",
    "/etc/passwd",
    "; rm -rf",
    "1=1--",
]


def test_no_prompt_contains_an_attack_payload() -> None:
    files = list(PROMPTS.glob("*.md"))
    assert files, "no prompt files found"
    for path in files:
        text = path.read_text(encoding="utf-8").lower()
        for payload in PAYLOADS:
            assert payload not in text, f"{path.name} contains the payload {payload!r}"


def test_red_prompt_states_role_rules_tools_and_target_facts() -> None:
    target = load_target(LABSHOP)
    prompt = build_red_prompt(target)
    assert "red-team" in prompt.lower()
    assert "rules of engagement" in prompt.lower()
    for tool in ("http_request", "read_response", "knowledge_search", "submit_flag"):
        assert tool in prompt
    assert str(len(target.objectives)) in prompt
    assert target.brief in prompt
    assert "PB{" in prompt  # the flag format
