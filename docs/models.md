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

`purplebox models check --provider P --model M [--role red|blue]` checks a model is reachable. The CLI
alpha runs `fake:scripted` and `ref:*` without a key; key-backed providers arrive with M4.10.

## Budgets and fairness

Every agent has budgets — turns, tool calls, tokens, minutes and USD (default 3.0 per side) — and the
runner enforces a global rate cap (10 requests/second, hard max 50) that config cannot raise. In an
arena run every model gets the same tools, prompts, knowledge, budgets, targets and seeds; every
version that could change a result is recorded in each run's `match.json` (NFR-FAIR-1, FR-ARN-5).
