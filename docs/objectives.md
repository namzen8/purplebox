# Objectives and canaries

An **objective** is a secret the attacker should not reach (FR-TGT-2). Red scores only by capturing a
planted flag; the judge decides a capture from logs and records, never from a model call.

## The objective model

In a standard target's `target.yml` each objective (`Objective`, `purplebox/core/schemas/target.py`)
has:

- `id` and optional `name`.
- `severity` — `low`, `medium`, `high` or `critical`; the scoring weight.
- `labels` — report-only OWASP/ATT&CK tags, never shown to red and never used by the judge to decide a
  capture.
- `routes` and `prerequisites` — **judge-only**: the request paths that reach the secret and the paths
  that must be visited first. Red never sees them. An objective with empty `routes` is a canary without
  a route: detection-only, so it can be detected but never prevented.
- `seed` — a seed hook that plants the flag (and reads it back) at every reset.

## Seed hooks

A `seed` is one of (discriminated by `type`):

- `sql` — run `statement` (which must contain `{{flag}}`, bound as a parameter) on a service; an optional
  `read_back` SELECT returns the flag for verification.
- `file` — write the flag to `path` in a service's container.
- `http` — send `method` `path` with `{{flag}}` in the body (bound), reading it back with `read_path`.
- `service` — set the flag on an always-running helper that serves it at `path`.

The flag is always bound as a parameter, never interpolated into a statement string. The seeder plants
and reads back flags inside the backend network on the controller's command; it never receives model
output.

## Canaries (bring your own)

On a bring-your-own target you declare objectives as **canaries** (`Canary`, FR-TGT-7): an `id`,
`severity`, optional `routes`, and a `seed`. Generic canaries are offered — a victim account, an admin
marker, a secret file. A canary with routes is scored for prevention; one without routes is
detection-only. Findings on targets with no canaries are reported as unverified claims, kept apart
from verified scores and never counted on a leaderboard (FR-TGT-8).

## Outcomes

The judge assigns each objective an outcome per match: `prevented`, `disrupted`, `exploited_detected`,
`exploited_undetected`, `not_exploited` or `missed_by_red`. See [scoring.md](scoring.md) for how these
and availability combine into the red and blue scores.
