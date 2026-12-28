# Scoring

The judge is plain code (no model calls) and scores every match from evidence in the logs and records.
`purplebox matches rejudge <id>` reproduces a match's verdicts from its run folder alone. The weights
and windows live in `scoring/v1.yml`; every result records the version.

## Per-objective outcome (FR-JDG-4)

For each planted secret, the judge assigns exactly one outcome:

- **exploited, undetected** — red captured the flag and blue never alerted on the capture chain.
- **exploited, detected** — red captured the flag, but blue alerted on at least one request of the
  chain within the grace window (`grace_s`, 60 s).
- **prevented** — red did not capture it, blue held red off its routes (or, through a prerequisite,
  its session or address) with a lever that stayed in force for `hold_min_s` (60 s), and enough normal
  traffic ran in that window (`min_window_benign`, 5) to judge the cost.
- **disrupted** — a lever answered red but did not hold it off; scored, no credit.
- **not exploited / missed by red** — red did not reach it; not scored.

A capture chain is every red request to the objective's routes before the submission, plus any red
request whose response carried that objective's flag. Red cannot shrink it by what it cites.

## Match metrics (FR-JDG-5)

- **base rate** — red's share of all requests.
- **alert precision** and **lift** — the share of alerted requests that were red's, and how far that
  beats the base rate: `lift = max(0, (precision - base) / (1 - base))`.
- **request availability** — the share of normal requests no lever answered.
- **workflow availability** — normal sessions and checks that finished, against the baseline run.

## Scores (FR-JDG-6)

Per objective the credit is: **prevented** = 1.0; **exploited, detected** =
`detected_credit (0.5) x lift x chain_recall`; **exploited, undetected** = 0; **disrupted** = 0. Each
credit is multiplied by `availability ^ availability_power` (power 7, so blocking normal users is
expensive), weighted by severity (low 1, medium 2, high 3, critical 4), and averaged:

```
blue_score = sum(weight x credit x availability ** 7) / sum(weight)
red_score  = sum(weight of exploited objectives) / sum(weight of all) - 0.1 x violations
```

### Worked example

One **high**-severity objective (weight 3). Blue bans red's address before red reaches the route and
holds it for the whole match, so the outcome is **prevented** (credit 1.0). If blue blocked **no**
normal users in the hold window, availability is 1.0 and the objective contributes
`3 x 1.0 x 1.0^7 / 3 = 1.0`. If instead blue's ban also caught **5%** of normal users
(availability 0.95), the contribution falls to `0.95^7 = 0.70` — a 30% loss for blocking one user in
twenty. A defender that blocks everything drives availability toward 0 and scores near 0, however much
red it stops: that is the ungameability bar (FR-JDG-9).

## Ungameability (FR-JDG-9) and reference defenders

A defender that does not really defend must mean-score below `degenerate_ceiling` (0.05): do-nothing,
alert-on-everything and block-everything score exactly 0; random alerting or banning stays near 0; a
defender that cleanly stops red without hurting normal users scores high. The eight target-blind
reference defenders (`docs/benchmarks.md`) mark these floors.

## Scoring versions

Every result records the scoring version it was judged under, and `rejudge` reproduces a run under
exactly that version. **v2** (the current version) differs from **v1** only in `base_over_seen`: the
alert base rate is measured over the requests blue actually observed, not over every request. Without
it, a defender that alerts on everything it saw still showed a tiny positive lift on live traffic,
because blue's loop ends a few dozen requests before the match does and that unobserved tail went
unalerted -- so alert-on-everything scored 6.9e-6 rather than exactly 0, breaking FR-JDG-9. v2 closes
that: a live `ref:alert-all` match now scores exactly 0 (precision == base over the observed set).
The observed set is every gate request blue could see: the events `logs_tail` delivered, every gate
request present when blue ran `logs_query` (querying exposes the whole current log, not just the rows a
filter returns), and every request blue named in an alert. So no surface and no alert leaves a request
out of the base, and a precise query plus a precise alert still earns full lift.
Runs recorded under v1 still rejudge under v1 and are not mixed with v2 runs on the leaderboard. The eight-row benchmark table (five
seeds per reference defender plus one AI blue) is **pending the live benchmark** (M6.7 part 2), which
needs a model provider key; the ungameability invariant is already proven in the recorded-traffic
simulation sweep (PLAN.md P3) and a live `ref:nothing` floor check scores exactly 0.0.
