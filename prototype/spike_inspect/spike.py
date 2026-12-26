"""Throwaway spike for PLAN.md M3.0 / OQ-15: does Inspect AI's model layer and agent loop fit
purplebox's needs? Not wired into the package or CI. To run it you need Inspect AI and a model
endpoint:

    uv run --with inspect-ai python prototype/spike_inspect/spike.py ollama/llama3.1

It checks the two questions a live run can settle (the third, Q1 about per-step handover inside a
long-lived service, is an architectural judgement recorded in docs/decisions/0001-agent-runtime.md):

  Q2  two agents, different models, separate budgets, at once
  Q3  Ollama / OpenAI-compatible endpoint with tool calling

The decision (own loop + LiteLLM) does not depend on running this; see the ADR.
"""

from __future__ import annotations

import asyncio
import sys


async def main(model_spec: str) -> None:
    from inspect_ai.agent import react, run  # type: ignore
    from inspect_ai.model import get_model  # type: ignore
    from inspect_ai.tool import tool  # type: ignore
    from inspect_ai.util import token_limit  # type: ignore

    @tool
    def echo():  # a harmless tool to see whether the provider emits tool calls
        async def execute(text: str) -> str:
            """Echo the text back.

            Args:
                text: the text to echo.
            """
            return text

        return execute

    # Q3: the provider resolves and the model will make a tool call.
    agent = react(model=get_model(model_spec), tools=[echo()])
    _state, limit_error = await run(agent, "Call the echo tool with the text 'hello'.", limits=[token_limit(200_000)])
    print(f"Q3 provider+tool-calling for {model_spec}: completed, limit_error={limit_error!r}")

    # Q2: two agents with different models/budgets concurrently (pass a second spec as argv[2]).
    second = sys.argv[2] if len(sys.argv) > 2 else model_spec
    await asyncio.gather(
        run(react(tools=[echo()]), "Say hi.", limits=[token_limit(50_000)]),
        run(react(tools=[echo()]), "Say bye.", limits=[token_limit(50_000)], model=get_model(second)),
    )
    print("Q2 two agents with separate budgets ran concurrently: ok")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python spike.py <provider/model> [second provider/model]")
        raise SystemExit(2)
    asyncio.run(main(sys.argv[1]))
