# Models

Red and blue are each driven by a model named with `--red` / `--blue`. Every tool call is validated
against its schema before it runs, and every prompt and response is written to the match's
`audit.jsonl`.

## Models that need no key

- `fake:scripted` — a deterministic scripted attacker used in CI and for floor checks. It is not a real
  attacker; it replays a fixed script per target.
- `ref:<name>` — the eight target-blind **reference defenders** blue is compared against (M6.7): one of
  `nothing`, `threshold`, `fixed-path-alert`, `alert-all`, `block-all`, `brief-block`, `random-alert`,
  `random-ban`. See [benchmarks.md](benchmarks.md).

## Real models (need a key or a local server)

Model calls go through LiteLLM, so a real model is any provider string LiteLLM understands:

- **Ollama** (local, the default for real runs) — no API key, but needs an Ollama server with the model
  pulled.
- An **OpenAI-compatible** endpoint, **Anthropic**, **OpenAI** or **Gemini** — these need an API key.

`purplebox models check --provider P --model M [--role red|blue]` checks a model is reachable. `fake:scripted`
and `ref:*` run without a key; a real `<provider>/<model>` string works through LiteLLM once the provider's
key or base URL is in the environment (M4.10).

## Verified access

Checked live on this host. `models check` probes tool calling and role acceptance; a red-only `labshop`
baseline then confirms the whole real-model path — the match loop drives the provider through LiteLLM
inside the controller, which reaches a host Ollama over `host.docker.internal`.

| Provider / model | Tool calling | Red role | Notes |
|---|---|---|---|
| `ollama/llama3.1:8b` (local) | yes | accepted | Three red-only labshop baselines ran to `complete`, each stopping at `max_turns` with 0 flags — an 8B local model is a weak attacker, not a path failure. |
| `anthropic/claude-sonnet-5-6` (red) | yes (probe) | **blocked** | Key present. The small `models check` probes pass, but the full red attack prompt is refused by Anthropic's hosted safety filter: the call returns `finish_reason: content_filter` with empty content and no tool calls (0 completion tokens). run_agent now reports this as `provider_blocked`. Anthropic cannot be benchmarked as a red model. |
| `anthropic/claude-sonnet-5-6` (blue) | yes | accepted | The defensive blue prompt passes the filter (`finish_reason: stop`) and the model calls the blue tools. Anthropic is usable as a defender. |
| `openai/*`, `gemini/*`, OpenAI-compatible | not verified here | — | A client builds with no key, but a call needs the provider key / base URL in the environment; no key was provided on this host. |

## Budgets and fairness

Every agent has budgets — turns, tool calls, tokens, minutes and USD (default 3.0 per side) — and the
runner enforces a global rate cap (10 requests/second, hard max 50) that config cannot raise. In an
arena run every model gets the same tools, prompts, knowledge, budgets, targets and seeds; every
version that could change a result is recorded in each run's `match.json` (NFR-FAIR-1, FR-ARN-5).
