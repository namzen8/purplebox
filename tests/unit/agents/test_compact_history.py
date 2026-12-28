"""compact_history bounds context growth by trimming OLD tool outputs, keeping recent ones full.

Neutral harness hygiene (see purplebox/agents/runtime.py): it trims only the agent's own past tool
output, never the system prompt, user, or assistant messages.
"""

from __future__ import annotations

from purplebox.agents.runtime import _ELIDED, _RECENT_TOOL_FULL, compact_history


def _history(n_tool: int) -> list[dict[str, str]]:
    msgs = [{"role": "system", "content": "S" * 5000}, {"role": "user", "content": "go"}]
    for i in range(n_tool):
        msgs.append({"role": "assistant", "content": "A" * 5000})
        msgs.append({"role": "tool", "tool_call_id": f"c{i}", "name": "http_request", "content": "B" * 5000})
    return msgs


def test_old_tool_outputs_are_trimmed_recent_ones_kept() -> None:
    msgs = _history(_RECENT_TOOL_FULL + 3)
    compact_history(msgs)
    tool = [m for m in msgs if m["role"] == "tool"]
    # the oldest tool messages are trimmed...
    assert tool[0]["content"].endswith(_ELIDED) and len(tool[0]["content"]) < 300
    # ...and the most recent _RECENT_TOOL_FULL stay full
    for m in tool[-_RECENT_TOOL_FULL:]:
        assert len(m["content"]) == 5000 and not m["content"].endswith(_ELIDED)


def test_system_user_assistant_are_never_trimmed() -> None:
    msgs = _history(_RECENT_TOOL_FULL + 3)
    compact_history(msgs)
    for m in msgs:
        if m["role"] != "tool":
            assert len(m["content"]) == 5000 if m["role"] == "assistant" else m["role"] in {"system", "user"}
    assert msgs[0]["role"] == "system" and len(msgs[0]["content"]) == 5000


def test_compaction_is_idempotent() -> None:
    msgs = _history(_RECENT_TOOL_FULL + 2)
    compact_history(msgs)
    snapshot = [m["content"] for m in msgs]
    compact_history(msgs)
    assert [m["content"] for m in msgs] == snapshot  # no double-trimming


def test_short_history_is_untouched() -> None:
    msgs = _history(2)
    before = [m["content"] for m in msgs]
    compact_history(msgs)
    assert [m["content"] for m in msgs] == before
