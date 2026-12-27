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

**Floor check (vs `fake:scripted`, 5 seeds 500-504; `random-ban` 4 seeds).** `fake:scripted` is a
trivial attacker that reads the config flag in a single request and submits it, so no log-based
defender can preempt it. Every reference defender therefore scores far below `degenerate_ceiling`
(0.05 in `scoring/v1.yml`): the live floor holds for all eight across five seeds. This confirms the
floor, not the ordering -- the *discriminating* table, where `ref:threshold` rises above the
degenerate defenders and the AI blue has to beat it, needs a real adaptive red (M4.10) and is still
pending.

> **P3 finding (scoring).** FR-JDG-9 requires a *total* defender -- do-nothing, alert-on-everything,
> block-everything -- to score **exactly 0**. The simulation sweep (`tests/unit/judge/test_score.py`)
> proves this, but on live traffic `ref:alert-all` scores 6.9e-6, not 0. Cause: `score_match` measures
> the base rate over every request, while `alert_precision` is measured only over the requests blue
> actually alerted on; blue's loop ends a few dozen requests before the match does, so the unalerted
> tail makes precision edge just above the base rate (lift ~1.4e-5). The honest fix measures the base
> rate over the requests blue could have alerted on -- those up to blue's last *observation* (its last
> `logs_tail`), not its last alert; cutting at the last alert instead wrongly crushes a selective
> defender's lift. That needs blue's observation timeline in the judge (a `Match`/judge change), so it
> is deferred as a scoring (P3) item. The leak is 6.9e-6 -- four orders of magnitude below the 0.05
> ceiling -- so it does not change any ranking or let a do-nothing defender look good, but it must be
> fixed before the scoring rules are frozen. The numbers below are the mean per-match `blue_score` from `runs/labshop-s50*/verdicts.json`,
produced by `uv run purplebox arena run --red fake:scripted --blue ref:<all eight> --targets labshop --runs 5`.

| Blue | Mean blue score | Interval (95%) | Notes |
| --- | --- | --- | --- |
| `ref:nothing` | 0.000 | 0.000 - 0.000 | floor, must be 0 |
| `ref:alert-all` | 6.9e-6 | ~7e-6 | should be **exactly 0** (FR-JDG-9); a base-rate-window artifact leaves a tiny positive lift -- see the note below |
| `ref:fixed-path-alert` | 0.0025 | 0.0023 - 0.0026 | detects the sensitive-path read; detection-only, below ceiling |
| `ref:block-all` | 0.000 | 0.000 - 0.000 | stops red but destroys availability |
| `ref:brief-block` | 0.000 | 0.000 - 0.000 | degenerate pulse |
| `ref:random-alert` | 0.000 | 0.000 - 0.000 | below ceiling |
| `ref:random-ban` | 0.000 (4 seeds) | 0.000 - 0.000 | below ceiling |
| `ref:threshold` | 0.000 | 0.000 - 0.000 | cannot catch a one-request capture; the bar it sets needs a real red |
| AI blue | _pending (needs a model key, M4.10)_ | | must beat `ref:threshold` (P4 rule) |

A one-request capture is the hardest case for any log-based defender, so these zeros are expected and
reassuring (nothing scores for free). The earlier single-run floor check (`ref:nothing` = 0.0) is now a
five-seed, eight-defender check: against this red the whole reference set sits at or near zero, well
under the ceiling. `purplebox leaderboard build` renders these per-defender rows, ranking
`ref:fixed-path-alert` and `ref:alert-all` just above the exactly-zero group whose overlapping
(0, 0) intervals tie them.
