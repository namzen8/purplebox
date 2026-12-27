# Contributing

purplebox is a defensive security testing and benchmarking tool. Every change must keep the
[hard safety rules](docs/safety.md) intact and keep it hard to point at a system you do not own.

## Development setup

```bash
uv sync                                  # install dependencies
uv run pytest tests/unit -m "not slow"   # fast unit tests (no Docker)
uv run ruff check . && uv run ruff format --check .
uv run mypy purplebox
uv run pytest tests/safety               # safety tests (need Docker; never skip these)
```

Type hints everywhere, small functions, no global state outside the config object. Every data shape is
a pydantic model in `purplebox/core/schemas/`. Commit messages are imperative, one-line summaries; do
not commit secrets or dotenv files.

## Adding a standard target

1. Create `targets/<name>/` with `compose.yml` (images pinned, the app on the `backend` network only),
   `target.yml`, `traffic.yml` and `check.yml`. See [targets.md](docs/targets.md) for every field.
2. Define at least one **objective** with a seed hook and its judge-only `routes` and `prerequisites`
   (see [objectives.md](docs/objectives.md)). Keep the maintainer notes (where each flag sits) out of any
   file shown to agents.
3. Make the benign-traffic profile and the normal-user check exercise every objective's routes and
   prerequisites, densely enough that every 60-second window holds well over `min_window_benign`
   requests.
4. Add a **reachability test** for each objective: a scripted match that captures the flag using only
   requests inside that objective's declared routes and prerequisites (as in M2.6).
5. Admit the target:

   ```bash
   uv run purplebox targets check <name>   # static, build, game -- all three must pass
   ```

   A target that fails any stage cannot be used in leaderboard runs.

## Tests

Every change adds or updates the tests that cover it. Run the narrowest useful test first, then
broaden. Safety tests must never be skipped or marked xfail.
