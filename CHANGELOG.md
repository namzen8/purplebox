# Changelog

All notable changes to purplebox. The format follows [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0-alpha] - 2026-12-28

The first command-line version someone else can run, before the dashboard, bring-your-own-app support
and the arena/leaderboard exist.

### Works now

- A full match or a red-only baseline on the `labshop` target from the command line, in a sealed
  Docker lab, with the match loop running inside the controller container.
- Deterministic agents for CI without a provider key: `fake:scripted` red and blue, and seven
  target-blind reference defenders (`ref:nothing`, `ref:threshold`, `ref:alert-all`, `ref:block-all`,
  `ref:brief-block`, `ref:random-alert`, `ref:random-ban`).
- A deterministic judge: per-objective outcomes, capture chains, scores, and `matches rejudge` that
  reproduces verdicts from a run folder alone.
- Replay-red mode (`match --replay-red ID --blue MODEL`): one recorded attacker replayed against many
  defenders, cheaply and without provider blocks; runs are labelled non-adaptive.
- A self-contained per-match report (`report.html` and `report.md`): outcomes, masked capture chains,
  an "Are your logs enough?" section, and a model-written fix plus a verified detection rule for each
  undetected exploit.
- The safety seal: allowlist, rate cap, damage guard, closed control APIs, and a `preflight` check,
  all covered by a safety test suite that is never skipped.

### Not built yet

- Real model matches (red or blue on a live provider): the controller image installs no `litellm` and
  passes no provider key. Deterministic and reference models run; priced-model matches do not.
- The AI-blue row of the reference benchmark. The eight reference-defender rows are run — 40 live
  matches, five seeds each, in `docs/scoring.md` — and confirm the FR-JDG-9 detection floor; the
  AI-blue row that must beat `ref:threshold` needs an adaptive red (M4.10, model key).
- Bring-your-own-app targets, the arena and leaderboard, the web dashboard, and the MCP server.
