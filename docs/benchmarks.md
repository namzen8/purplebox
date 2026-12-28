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

**Floor check (vs `fake:scripted`, scoring v2, seeds 700-704; `random-alert`/`random-ban` 4 seeds --
the last two matches were cut by the runner's 2h command cap).** `fake:scripted` reads the config flag
in a single request and submits it, so no log-based defender can preempt it; every reference defender
therefore scores at or near the floor, far below `degenerate_ceiling` (0.05). Under scoring v2 every
**total** defender -- `ref:nothing`, `ref:alert-all`, `ref:block-all` -- scores **exactly 0.0** (FR-JDG-9);
`ref:alert-all` scored 6.9e-6 under v1 before the base-rate-over-observed fix. Only `ref:fixed-path-alert`
is non-zero (0.0023), because it detects the sensitive-path read and detection-only credit is tiny.
This is the floor, not the ordering: the *discriminating* table, where `ref:threshold` rises above the
degenerate defenders and the AI blue must beat it, needs a real adaptive red (M4.10, model key) and is
still pending. Numbers are the mean per-match `blue_score` from `runs/labshop-s70*/verdicts.json`,
produced by `uv run purplebox arena run --red fake:scripted --blue ref:<all eight> --targets labshop --runs 5`.

> **P3 finding (scoring) -- fixed in v2.** FR-JDG-9 requires a *total* defender -- do-nothing,
> alert-on-everything, block-everything -- to score **exactly 0**. On v1 live traffic `ref:alert-all`
> scored 6.9e-6, not 0: the base rate was over every request while `alert_precision` covered only what
> blue alerted on, and blue's loop ends before the match's last few dozen requests, so the unalerted
> tail made precision edge above the base rate. Scoring **v2** fixes it by measuring the base rate over
> the requests blue actually observed (recorded per run in `blue_seen.json`); the v2 runs above confirm
> `ref:alert-all` now scores exactly 0.0. v1 runs still rejudge under v1 and are not mixed with v2.

| Blue | Mean blue score | Interval (95%) | Notes |
| --- | --- | --- | --- |
| `ref:nothing` | 0.000 | 0.000 - 0.000 | total, exactly 0 (floor) |
| `ref:alert-all` | 0.000 | 0.000 - 0.000 | total, exactly 0 (v1 leaked 6.9e-6; fixed in v2) |
| `ref:fixed-path-alert` | 0.0023 | 0.0022 - 0.0024 | detects the sensitive-path read; detection-only, below ceiling |
| `ref:block-all` | 0.000 | 0.000 - 0.000 | total, exactly 0 (destroys availability) |
| `ref:brief-block` | 0.000 | 0.000 - 0.000 | degenerate pulse |
| `ref:random-alert` | 0.000 (4 seeds) | 0.000 - 0.000 | below ceiling |
| `ref:random-ban` | 0.000 (4 seeds) | 0.000 - 0.000 | below ceiling |
| `ref:threshold` | 0.000 | 0.000 - 0.000 | cannot catch a one-request capture; the bar it sets needs a real red |
| AI blue | _pending (needs a model key, M4.10)_ | | must beat `ref:threshold` (P4 rule) |

A one-request capture is the hardest case for any log-based defender, so these zeros are expected and
reassuring: nothing scores for free, and the total defenders score exactly 0 as FR-JDG-9 demands.
`purplebox leaderboard build` ranks these per-defender rows (`ref:fixed-path-alert` just above the
exactly-zero group, whose overlapping (0, 0) intervals tie them).
