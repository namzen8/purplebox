<h1 align="center">purplebox</h1>

<p align="center"><b>An autonomous AI attacker and an autonomous AI defender fight over a real app inside a sealed Docker lab. A deterministic judge keeps score. Which model wins?</b></p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#how-a-match-works">How it works</a> ·
  <a href="#safety-model">Safety</a> ·
  <a href="#scoring">Scoring</a> ·
  <a href="#bring-your-own-app">Your own app</a>
</p>

<p align="center">
  <img alt="status" src="https://img.shields.io/badge/status-alpha%20(v0.1.0--alpha.1)-orange">
  <img alt="python" src="https://img.shields.io/badge/python-3.12-blue">
  <img alt="docker" src="https://img.shields.io/badge/docker-compose%20v2-2496ED">
</p>

---

AI agents can now find and exploit web vulnerabilities on their own. Can other AI agents notice and stop them **without hurting normal users**? purplebox is a benchmark for exactly that question, built for **web APIs and backends**.

- 🔴 **Red** — an autonomous AI attacker. It gets the app's address and one line about what it is, then explores, plans and attacks over HTTP. It scores **only** by capturing secret **flags** planted in the app.
- 🔵 **Blue** — an autonomous AI defender. It sees only the **logs** and a few levers (ban an address, block a session, rate-limit a path, write filter rules). It writes its own detection rules as the match runs.
- ⚖️ **The judge** — plain, deterministic code (no model calls). It verifies every flag against evidence in the traffic and decides each secret's fate: *exploited & undetected*, *exploited but detected*, *prevented*, or *not exploited*.

**No prewritten attack scripts. No shipped detection rules.** Both sides are given tools and a goal, and decide everything themselves. Blue's score is always read against what red does with **no defender** (a baseline run) and against simple **reference defenders**, so a defender that does nothing — or that blocks everything — scores zero.

> ⚠️ **Defensive, own-target-only tool.** purplebox only ever attacks a target you declare and run inside its own sealed lab. It has no features for targeting real hosts. See [Safety model](#safety-model).

<p align="center">
  <img alt="purplebox dashboard: an AI-vs-AI match replayed" src="docs/media/purplebox-demo.gif" width="90%">
</p>

<p align="center"><i>A match replayed in the dashboard: DeepSeek-V4.1-Flash (red) probes the API and captures flags while Claude-Sonnet-5.6 (blue) reads the logs and raises alerts. (<a href="docs/media/purplebox-demo.mp4">mp4</a>)</i></p>

## Architecture

Every arrow that carries attack traffic stays on an `internal: true` Docker network with no route to the host or the internet. Only the **controller** reaches the internet (for model APIs), and only the **runner** ever emits attack traffic.

```mermaid
flowchart LR
    subgraph egress["egress net (bridge)"]
        C["<b>controller</b><br/>red & blue agents · judge<br/>REST + SSE · dashboard :7777"]
    end
    subgraph lab["lab net (internal)"]
        R["<b>runner</b><br/>red's tools (HTTP only)<br/>allowlist · rate cap · damage guard"]
        TR["<b>traffic</b><br/>benign users +<br/>normal-user check"]
    end
    subgraph backend["backend net (internal)"]
        G["<b>gate</b><br/>reverse proxy · JSON access log<br/>blue's levers · flag match"]
        T["<b>target</b><br/>labshop or your app"]
        S["<b>seeder</b><br/>plants & reads back flags"]
    end

    C -->|"commands red's tool calls"| R
    R -->|"attack traffic"| G
    TR -->|"normal traffic"| G
    G --> T
    S --> T
    C -.->|"control API (tokens)"| G
    C -.->|"control API (tokens)"| S
    G -.->|"gate + target logs (shared volume)"| C
```

The internet-facing **controller** runs the match loop, both agents' runtimes, blue's tools, the judge, the report/arena/leaderboard builders, the REST API + SSE stream, and serves the dashboard. The **runner** is the only component allowed to send attack traffic, and it keeps an allowlist that holds **only the gate**. The **gate** fronts the target, logs every request as JSON, applies blue's levers, and records flag-bearing responses to a judge-only log. The **target** is reachable only through the gate. A **docker-socket-proxy** lets the controller restart only containers labelled `purplebox.role=target`, nothing else.

## How a match works

```mermaid
sequenceDiagram
    autonumber
    participant Red as 🔴 Red (AI)
    participant Runner
    participant Gate
    participant Target
    participant Blue as 🔵 Blue (AI)
    participant Judge as ⚖️ Judge

    loop until a budget (turns · tool calls · tokens · minutes · USD) is spent
        Red->>Runner: tool call — http_request / scan / read_response
        Runner->>Runner: allowlist + rate cap + damage guard
        Runner->>Gate: HTTP request
        Gate->>Target: proxy
        Target-->>Gate: response
        Gate-->>Runner: response  (flag in body → judge-only log)
        Runner-->>Red: response
        Gate-->>Blue: JSON access logs (no identities)
        Blue->>Gate: lever — ban / block / rate-limit / rule
    end
    Note over Judge: afterwards, from logs & records only — no model calls
    Judge->>Judge: verify each flag, score blue vs the no-defender baseline
```

Red never sees objective names or the judge-only log. Blue never sees red's prompts, notes, submitted flags, or who sent each request. `purplebox matches rejudge <id>` reproduces any verdict from the run folder alone.

## Requirements

- **Docker** + Docker Compose v2
- **[uv](https://docs.astral.sh/uv/)** and **Python 3.12**
- A model to play the agents, one of:
  - **[Ollama](https://ollama.com)** on the host for a local, free model (e.g. `ollama pull qwen2.5-coder:14b`), **or**
  - an API key for Anthropic / OpenAI / Gemini / any OpenAI-compatible endpoint (via [LiteLLM](https://docs.litellm.ai)).
- No key is needed for the deterministic `fake:scripted` agents or the reference defenders.

## Quick start

```bash
# 0. see a recorded match right away — no model key, no Docker
uv sync
uv run purplebox matches replay full-match --runs-dir tests/fixtures/runs

# 1. install the CLI on your PATH
uv tool install .                 # puts the "purplebox" command on your PATH

# 2. start the sealed lab (controller, gate, runner, seeder, traffic, labshop target)
purplebox up                      # generates the lab tokens in .env, builds, prints your dashboard token

# 3. prove the lab is sealed before any match (exits non-zero if not)
purplebox preflight

# 4. run a red-only baseline with a local Ollama model
purplebox match --target labshop --red ollama/qwen2.5-coder:14b --no-blue --seed 1

# 5. watch live / replay in the dashboard (paste the dashboard token from step 2)
open http://127.0.0.1:7777
```

## Usage

### Configure a model

A model string is `<provider>/<model>`. Keys and base URLs come from the environment or a git-ignored `.env` (never from code); LiteLLM reads them.

```bash
purplebox up                      # creates .env with random lab tokens; add the keys you want to that file,
                                  # then run it again so the controller picks them up
# ANTHROPIC_API_KEY=...           # OPENAI_API_KEY=... / OPENAI_API_BASE=... / GEMINI_API_KEY=...
# OLLAMA_API_BASE defaults to http://host.docker.internal:11434
```

| String | Plays as |
|---|---|
| `ollama/qwen2.5-coder:14b` | a local Ollama model |
| `anthropic/claude-sonnet-5-6` | an Anthropic model (via LiteLLM) |
| `openai/gpt-...` · `gemini/...` | hosted API models |
| `fake:scripted` | a deterministic fixture agent (CI, no key) |
| `ref:threshold`, `ref:block-all`, … | a reference defender (blue only, no key) |

### Run a match

```bash
# a full match: live red vs live blue
purplebox match --target labshop --red ollama/qwen2.5-coder:14b --blue anthropic/claude-sonnet-5-6 --seed 1

# a baseline: red alone, no defender (blue is always scored against this)
purplebox match --target labshop --red ollama/qwen2.5-coder:14b --no-blue --seed 1

# blue against a fixed, recorded attacker (fair, repeatable)
purplebox match --replay-red <baseline-id> --blue ref:threshold   # the recording fixes the seed
```

Useful flags: `--seed N` (controls flags, benign traffic and mutation), `--minutes N` (wall-clock budget per side), `--turns N` (raise the per-agent turn cap for a longer run), `--strict` (replay each capture chain against a fresh target when judging).

### Inspect, replay, report

```bash
purplebox matches list                 # every run folder
purplebox matches show <id>            # outcome, scores, metrics
purplebox matches replay <id>          # step-by-step, as the dashboard shows it
purplebox matches report <id>          # a self-contained HTML + Markdown report
purplebox matches rejudge <id>         # re-derive verdicts from the logs (must reproduce)
```

### Arena & leaderboard

```bash
# run every red model against every blue model, several seeds each
purplebox arena run --red modelA,modelB --blue modelC,modelD --runs 5

purplebox leaderboard build            # static site + JSON from the run folders
```

Every version that could change a result (prompts, knowledge, budgets, targets, seeds, scoring weights) is recorded, so arena runs stay fair and comparable.

### Stop the lab

```bash
docker compose down
```

## Bring your own app

Point purplebox at an app **you own and run**. Create a `purplebox.yml` that references only services defined in your own compose files, and opt in explicitly:

```yaml
i_own_this_target: true            # required — no flag, no match
```

```bash
purplebox targets list                 # built-in targets
purplebox targets validate targets/    # static checks
purplebox targets check <name>         # admission check: static, build, game
purplebox match --own purplebox.yml --red <model> --blue <model>
```

Public IPs, public hostnames, `network_mode: host`, extra networks and `extra_hosts` on targets are rejected. Built-in targets include `labshop` (the default), plus `crapi`, `juice-shop`, `dvga` and `vibecart`.

## Safety model

purplebox is built to be hard to point at a system you do not own. The rules are enforced in code, not just documented:

1. **Attack traffic never leaves the lab** — only the runner sends it, and it sits only on `internal: true` networks with no route to the host or internet.
2. **Red can reach exactly one host: the gate.** Any other host, any IP literal, or any name resolving outside the lab is refused before it is sent, and logged.
3. **Public targets are refused** — target config may only reference services in the lab compose files.
4. **Ownership is confirmed** — bring-your-own-target requires `i_own_this_target: true`.
5. **No denial of service** — every agent has budgets and the runner enforces a global rate cap (default 10 req/s, hard max 50) that config cannot raise.
6. **Proof, not damage** — a damage guard blocks destructive requests (SQL `DROP`/`TRUNCATE`/unscoped `DELETE`, shell delete/download, reverse-shell strings, huge bodies) and logs them as violations.
7. **Everything is logged** to `runs/<match-id>/audit.jsonl`.
8. **Untrusted content stays data** — model output, tool inputs and target responses are never executed as shell; every tool call is schema-validated.
9. **Control APIs stay closed** — the gate, runner and seeder control APIs each require a token only the controller holds.
10. **The judge is deterministic and blind spots stay closed** — no model calls; neither side sees the other's secrets.
11. **No C2, no attack infrastructure** — nothing that targets real hosts, hides traffic or evades detection on real systems.

Report vulnerabilities through the GitHub **Security** tab (see [SECURITY.md](SECURITY.md)).

## Scoring

The judge assigns each planted secret one outcome (*exploited & undetected*, *exploited but detected*, *prevented*, *disrupted*, *not exploited*) and turns it into a score that **cannot be gamed**: credit is multiplied by `availability ** 7`, so blocking normal users is expensive, and a defender that blocks or alerts on everything scores near zero. Full rules and a worked example: **[docs/scoring.md](docs/scoring.md)**.

## Project layout

```text
compose.yml          the sealed lab (controller, runner, gate, seeder, traffic, socket proxy, target)
purplebox/           the Python package: core · controller · models · agents · runner · gate ·
                     seeder · blue · targets · judge · arena · knowledge · traffic · report · mcp
targets/             built-in targets (labshop, crapi, juice-shop, dvga, vibecart)
knowledge/           searchable OWASP / ATT&CK reference notes (labels only, no procedures)
scoring/             versioned scoring weights (v1.yml)
dashboard/           Vue 3 + Vite dashboard, built to static files the controller serves
schemas/             JSON Schema exported from the pydantic models
docs/                scoring, models, targets, safety, benchmarks, MCP, objectives
tests/               unit · integration · safety
```

## Development

```bash
uv run pytest tests/unit -m "not slow"     # fast unit tests, no Docker
uv run pytest tests/safety                 # safety tests (need Docker)
uv run pytest tests/integration            # full-lab tests (need Docker)
uv run ruff check . && uv run ruff format --check .
uv run mypy purplebox/core
purplebox schema export                    # regenerate schemas/ from the pydantic models
```

Python 3.12 · [FastAPI](https://fastapi.tiangolo.com) · [pydantic v2](https://docs.pydantic.dev) · [httpx](https://www.python-httpx.org) · [LiteLLM](https://docs.litellm.ai) · [Typer](https://typer.tiangolo.com) · Docker Compose v2 · Vue 3.
