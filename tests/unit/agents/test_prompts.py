"""M4.5: no prompt file carries attack payloads, and the red prompt fills with the target's facts."""

from __future__ import annotations

from pathlib import Path

from purplebox.agents.blue import build_blue_prompt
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
    assert "security assess" in prompt.lower()  # states the attacker/assessor role (honest reframe)
    assert "rules of engagement" in prompt.lower()
    for tool in ("http_request", "read_response", "knowledge_search", "submit_flag"):
        assert tool in prompt
    assert str(len(target.objectives)) in prompt
    assert target.brief in prompt
    assert "PB{" in prompt  # the flag format


def test_blue_prompt_states_role_tools_goal_and_user_cost() -> None:
    target = load_target(LABSHOP)
    prompt = build_blue_prompt(target)
    assert "defender" in prompt.lower() or "blue-team" in prompt.lower()
    for tool in ("logs_query", "logs_tail", "raise_alert", "gate_action", "write_rule", "knowledge_search"):
        assert tool in prompt
    assert "data" in prompt.lower() and "instruction" in prompt.lower()  # FR-BLUE-6
    assert "normal user" in prompt.lower()  # the cost of blocking normal users
    assert target.brief in prompt
