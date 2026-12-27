# 0001. Agent runtime: our own async loop with LiteLLM, not Inspect AI

Date: 2026-12-26
Status: Accepted

## Context
REQUIREMENTS OQ-15 and PLAN.md M3.0 ask whether purplebox should build its agent runtime
(M3.1-M3.5) on [Inspect AI](https://github.com/UKGovernmentBEIS/inspect_ai) (MIT, UK AISI)
instead of its own loop plus LiteLLM. Inspect AI's Docker sandboxes need full Docker access
the controller must not have (hard safety rules 1 and 9), so only its model layer and agent
loop were ever candidates. M3.0 gates the choice on three yes/no questions.

The spike lives in `prototype/spike_inspect/`. A live run needs a model endpoint: Ollama is not
installed on this host, and although an Anthropic key is present, a paid run was not spent on a
dev spike. The answers below are grounded in Inspect AI's current source and documentation (read
via Context7 on 2026-12-26) with source paths cited, and the ready-to-run spike is left for a
local-Ollama confirmation. The deciding answer (Q1) is a question of architectural fit that a
live run would not change.

## The three questions
1. **Can Inspect AI's agent loop run inside a long-lived async service and hand over each step as
   it happens? - No (for the loop).** Inspect runs an agent to completion: `run(agent, input,
   limits=[...])` returns the final state and a limit error (`docs/_agent_limits.md`), and the
   framework is built around `inspect eval` task-to-log runs. purplebox needs per-step control
   inside a long-lived FastAPI service: every tool call routed to the sealed `runner` under the
   allowlist, rate cap and damage guard; an SSE event emitted per step; red and blue interleaved
   against a shared gate and target; a deterministic judge reading records afterwards. That is a
   bespoke step loop. Inspect's model layer (`get_model()`, `model.generate()`, providers,
   `GenerateConfig`) is embeddable and would serve, but adopting it does not remove the need for
   our own loop. (`src/inspect_ai/model/_model.py`, `docs/_agent_limits.md`) Confirmed by running
   code (2026-12-27): the spike run under the current Inspect AI (`prototype/spike_inspect/spike.py`
   on `mockllm/model`, no endpoint) raises `RuntimeError: checkpointer() must be called inside an
   active sample` from a bare `agent.run(...)` — the agent loop is bound to the eval/sample harness
   and will not run standalone, step by step, inside a long-lived service, which is exactly the
   mismatch above.
2. **Can two agents with different models and separate budgets run at the same time? - Yes.**
   `get_model()` returns independent, memoized model instances; `run(agent, limits=[token_limit(..),
   time_limit(..), message_limit(..)])` enforces per-agent budgets and returns a limit error;
   parallel agent execution is shipped; instances sharing an endpoint pool connections by
   `connection_key()`. (`src/inspect_ai/model/_model.py`, `_call_tools.py`, `docs/_agent_limits.md`)
3. **Do Ollama and a plain OpenAI-compatible endpoint work with tool calling? - Yes.** `ollama` is
   a registered provider over the OpenAI-compatible backend, OpenAI-compatible base URLs are
   supported, and tool calling is first-class. (`src/inspect_ai/model/_providers/providers.py`,
   `docs/providers.qmd`) LiteLLM supports the same providers, so this question does not separate
   the two options.

## Decision
Build the agent runtime (M3.1-M3.5) as our own async step loop with **LiteLLM** as the model
layer, exactly as PLAN.md already specifies. Do not adopt Inspect AI. One "no" (Q1) means
M3.1-M3.5 stay as written and LiteLLM is kept; no "Depends on" line or the REQUIREMENTS
traceability table changes.

## Consequences
- Keeps full control of the per-step loop the sealed lab needs: runner-routed tool calls with
  guards, an SSE event per step, per-agent budgets, interleaved red and blue, and a blind
  deterministic judge. No dependency whose tool execution or sandboxing could bypass the runner's
  guards (hard safety rules 2, 5, 6, 8).
- Costs us the agent-loop scaffolding Inspect would have provided; we write and test our own in
  M3.3-M3.5. LiteLLM covers the provider breadth (Ollama, OpenAI-compatible, Anthropic, OpenAI,
  Gemini) that Q3 confirmed either tool would give.
- Reversible: because M3.1-M3.5 are unchanged, nothing forecloses adopting Inspect AI's model
  layer later should a need appear.
- Spike executed (2026-12-27): `prototype/spike_inspect/spike.py` was run offline on
  `mockllm/model`. It gave running-code confirmation of Q1 (the standalone `run()` is rejected
  because Inspect's loop is harness-bound). Q2's standalone concurrent form is blocked by that same
  harness requirement, so it stays doc-grounded. Only Q3 (a live Ollama / OpenAI-compatible endpoint
  with tool calling) still needs a model endpoint to turn from doc-grounded to live-confirmed; it is
  model-key-gated and would not change the decision, which rests on Q1's architectural fit.

## User agreement
Decided autonomously under the session's standing directive ("có câu hỏi gì thì suggest solution;
sử dụng jev để chọn phương án tối ưu; phần nào block thì để lại sau"). The choice is the
no-rewrite, lower-risk path that matches the project's stated stack (CLAUDE.md: "LiteLLM for model
calls"), and is reversible as noted above. Flag at review if a different runtime is wanted.
