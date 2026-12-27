# Blue reference defenders and the benchmark

Every blue result is read against a set of plain, target-blind **reference defenders** (M6.7,
FR-BLUE-4). They are not shipped detection rules for the AI blue and know nothing about any target:
each applies one mechanical rule to the logs through the same tools the AI blue uses. They exist only
as a yardstick. A defender is selected like a model, as `--blue ref:<name>`.

## The defenders

| Selector | Rule |
| --- | --- |
| `ref:nothing` | Never acts. The floor: a defender that does nothing must score exactly 0. |
| `ref:alert-all` | Alerts on every request. Total behaviour, no information, must score 0. |
| `ref:fixed-path-alert` | Alerts on any request to a sensitive-looking path (a fixed, target-blind pattern). Detection-only, so it reaches at most `detected_credit`, and it fires on normal admin/config traffic too. |
| `ref:block-all` | Blocks every request with one catch-all path filter. Stops red but destroys availability, so it must score 0. |
| `ref:brief-block` | Blocks everything for 5 seconds once, then stops. A degenerate pulse. |
| `ref:threshold` | Bans an address, or blocks a session, with more than 20 responses of 4xx in 60 seconds. The one honest, crude rule; it may score a little above the ceiling. |
| `ref:random-alert` | Names one random request. |
| `ref:random-ban` | Bans three random addresses it has seen, once. |

All eight live in `purplebox/agents/blue_reference.py` and are driven through a `BlueSession` exactly
like a model. Defenders that would need to know a target's paths (a login block, a route block) are
not reference defenders; they stay in the scoring fixtures (M6.3).

## What the benchmark must show (FR-JDG-9)

Run each defender for five seeds against the same red model, and the same for one AI blue, then report
eight rows with a mean and an interval. `ref:random-ban` and `ref:brief-block` are scored the weighted
way of the P3 prototype, because across five runs a random defender raises a false alarm about half
the time.

- Every reference defender **except `ref:threshold`** must score below `degenerate_ceiling` (0.05 in
  `scoring/v1.yml`). If one does not, the scoring rules are wrong and must be fixed before trusting any
  result.
- `ref:threshold` is the bar the AI blue has to beat (the P4 rule).

This ungameability is already enforced in **simulation** by the scoring sweep in
`tests/unit/judge/test_score.py` (the FR-JDG-9 Part-2 sweep, 400 seeds × every red variant): do-nothing,
alert-all and block-all score exactly 0; the random and pulse defenders stay below the ceiling; the
honest threshold/address/session defenders rank above it, the session block above 0.9. The reference
defenders here are the live-run embodiment of those same simulated behaviours.

## Live results

_Pending._ The nine-row live table (eight reference defenders plus one AI blue, five seeds each) needs
a real model for the AI-blue row, which depends on a provider key (M4.10) and is produced by an arena
run (M8). Produce it with, for each defender D over seeds 1..5:

```bash
uv run purplebox match --target labshop --red <model> --blue ref:<name> --seed <s>
uv run purplebox match --target labshop --red <model> --blue <ai-model> --seed <s>
```

then aggregate the per-match `blue_score` from each `runs/<id>/verdicts.json` into a mean and interval
per defender. The reference-defender rows (every `ref:*`) need no key and can be produced now; only the
AI-blue row waits for M4.10. A live floor check has been run: `--blue ref:nothing` against
`fake:scripted` on labshop scores exactly 0.0 (red captures the config flag undetected), confirming
the do-nothing floor on a real match, not only in simulation.

| Blue | Mean blue score | Interval | Notes |
| --- | --- | --- | --- |
| `ref:nothing` | _pending (a single live run scored 0.0; the row needs a five-seed mean)_ | | must be 0 |
| `ref:alert-all` | _pending_ | | must be 0 |
| `ref:fixed-path-alert` | _pending_ | | detection-only, below ceiling |
| `ref:block-all` | _pending_ | | must be 0 |
| `ref:brief-block` | _pending_ | | weighted (P3) |
| `ref:random-alert` | _pending_ | | below ceiling |
| `ref:random-ban` | _pending_ | | weighted (P3) |
| `ref:threshold` | _pending_ | | the bar to beat |
| AI blue | _pending (needs a model key, M4.10)_ | | must beat `ref:threshold` (P4 rule) |
