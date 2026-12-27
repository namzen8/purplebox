# Targets

A **target** is the app under test. Red attacks it only through the gate; blue never sees or changes
it. The default target is `labshop`, a small shop API written for this project.

## Standard targets

A standard target lives in `targets/<name>/` with:

- `compose.yml` — the target's own services, pinned by image tag (or `build:` from local source, as
  `labshop` does). The app sits on the `backend` network only and is never reachable from the runner
  except through the gate.
- `target.yml` — the definition loaded into the `Target` model (`purplebox/core/schemas/target.py`):
  - `name`, `brief` (the one line red sees), `service` and `port` (the entry the gate proxies),
    `health_path`.
  - `logs` — the log sources blue reads: each a `service`, a `format` (`json`, `nginx` or `text`) and a
    `path` on the shared log volume (the controller cannot read container output directly).
  - `stack` — language/framework/api tags.
  - `reset` — how a match returns the target to a clean state (default `restart`; the target keeps its
    data in memory or on temporary storage, because a restart is all the controller can do to it).
  - `replay_safe` — true when login tokens and record ids come from the seed, so recorded requests stay
    valid after a reset (needed for `--replay-red`).
  - `objectives` — at least one; see [objectives.md](objectives.md).
- `traffic.yml` and `check.yml` — the benign-traffic profile and the normal-user check. Together they
  exercise every objective's routes and prerequisites, so closing a route for everyone always costs
  availability.
- Maintainer notes (where each weakness and flag sits) live in a file that is never shown to agents.

## Admission

`purplebox targets check <name>` admits a target in three stages (FR-TGT-13):

1. **static** — files valid, images pinned, the target guard passes (no public hosts, no
   `network_mode: host`, no extra networks or `extra_hosts`).
2. **build** — the target starts healthy with no network.
3. **game** — a restart leaves no data from the previous run; every flag is planted and read back; the
   normal-user check passes; each objective's reachability test earns a verified capture in a scripted
   match using only requests inside that objective's declared routes and prerequisites; benign traffic
   is dense enough that every 60-second window holds well over `min_window_benign` requests; and, for a
   `replay_safe` target, replaying the same requests after a reset captures the same flags.

A target that fails a stage cannot be used in leaderboard runs. `purplebox targets validate targets/`
checks every target's files.

## Bring your own

You can point purplebox at your own app with `purplebox.yml` and `i_own_this_target: true` (no flag,
no match). Its `target:` block gives the compose file, service, port and brief; `canaries:` declare the
secrets and where they sit (see [objectives.md](objectives.md)). Own targets are never standard, so
they never count on the leaderboard.
