"""The `purplebox` command.

Every subcommand of REQUIREMENTS section 8 exists with `--help`. None is implemented yet: each
prints "not implemented yet" and exits 1 (FR-CLI-1, FR-CLI-3). Later milestones fill them in.
"""

from __future__ import annotations

import typer

from purplebox.core.exit_codes import SAFETY_REFUSAL, USER_ERROR

app = typer.Typer(
    name="purplebox",
    help="A sealed arena for autonomous red-versus-blue security matches, deterministically scored.",
    no_args_is_help=True,
    add_completion=False,
)


def _todo() -> None:
    """Every stub command ends here until its milestone implements it."""
    typer.echo("not implemented yet")
    raise typer.Exit(USER_ERROR)


@app.command()
def up() -> None:
    """Write any missing lab tokens to .env, then start the lab."""
    import subprocess

    from purplebox.core.lab import ensure_env, read_token

    added = ensure_env()
    typer.echo(f"lab tokens ready ({len(added)} added)")
    subprocess.run(["docker", "compose", "up", "-d", "--build"], check=False)
    token = read_token("PURPLEBOX_TOKEN")
    if token:  # the dashboard token the user needs for every /api request (the control tokens stay secret)
        typer.echo(f"dashboard token: {token}")


@app.command()
def down() -> None:
    """Stop the lab and remove its containers."""
    import subprocess

    subprocess.run(["docker", "compose", "down"], check=False)


@app.command()
def preflight() -> None:
    """Run the isolation safety checks and refuse to go on if one fails."""
    import subprocess

    from purplebox.core.preflight import run_preflight

    subprocess.run(  # clear any old stamp first, so a failed preflight leaves no stale pass behind
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "controller",
            "python",
            "-c",
            "from purplebox.controller.match import clear_preflight_stamp; clear_preflight_stamp()",
        ],
        check=False,
    )
    results = run_preflight()
    for result in results:
        if result.ok:
            typer.echo(f"ok   {result.description}")
        else:
            typer.echo(f"FAIL {result.description} (got {result.result}, want {result.expect})")
    if all(result.ok for result in results):
        subprocess.run(  # stamp the controller so an API-started match can confirm the full preflight ran
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "controller",
                "python",
                "-c",
                "from purplebox.controller.match import write_preflight_stamp; write_preflight_stamp()",
            ],
            check=False,
        )
        typer.echo("preflight ok")
        return
    failed = next(result for result in results if not result.ok)
    typer.echo(f"preflight failed: {failed.description}")
    raise typer.Exit(SAFETY_REFUSAL)


@app.command()
def match(
    target: str = typer.Option("labshop", "--target"),
    red: str = typer.Option("", "--red"),
    blue: str = typer.Option("", "--blue"),
    no_blue: bool = typer.Option(False, "--no-blue"),
    replay_red: str = typer.Option("", "--replay-red"),
    own: str = typer.Option("", "--own"),
    seed: int = typer.Option(0, "--seed"),
    minutes: int = typer.Option(0, "--minutes"),
    turns: int = typer.Option(0, "--turns"),
    strict: bool = typer.Option(False, "--strict"),
) -> None:
    """Play one match with --blue, a baseline run with --no-blue, or a fixed attacker with --replay-red."""
    if not red and not replay_red:
        typer.echo("--red is required (or --replay-red ID to replay a recorded attacker)")
        raise typer.Exit(USER_ERROR)
    from purplebox.controller.match import launch_in_container, launch_own, launch_replay

    try:
        if own:
            if blue:
                run_dir = launch_own("full", own, red, blue, seed, minutes=minutes, turns=turns)
            elif no_blue:
                run_dir = launch_own("baseline", own, red, "", seed, minutes=minutes, turns=turns)
            else:
                typer.echo("pass --blue MODEL for a full match, or --no-blue for a baseline run")
                raise typer.Exit(USER_ERROR)
        elif replay_red:
            if not blue:
                typer.echo("--replay-red needs --blue MODEL (the defender to test against the fixed attacker)")
                raise typer.Exit(USER_ERROR)
            run_dir = launch_replay(replay_red, blue)
        elif no_blue:
            run_dir = launch_in_container("baseline", target, red, "", seed, minutes=minutes, turns=turns)
        elif blue:
            run_dir = launch_in_container("full", target, red, blue, seed, minutes=minutes, turns=turns)
        else:
            typer.echo("pass --blue MODEL for a full match, or --no-blue for a baseline run")
            raise typer.Exit(USER_ERROR)
    except RuntimeError as error:
        typer.echo(f"match failed: {error}")
        raise typer.Exit(SAFETY_REFUSAL) from error
    import json as _json

    status = _json.loads((run_dir / "match.json").read_text()).get("status")
    if status == "failed":  # a two-sided match that a component failure ended; no verdicts were written
        typer.echo(f"match failed: {run_dir} (see match.json)")
        raise typer.Exit(USER_ERROR)
    typer.echo(f"match complete: {run_dir}")


leaderboard = typer.Typer(help="Build and inspect the static leaderboard.", no_args_is_help=True)
app.add_typer(leaderboard, name="leaderboard")


@leaderboard.command("build")
def leaderboard_build(
    out: str = typer.Option("site", "--out"),
    runs: str = typer.Option("runs", "--runs"),
) -> None:
    """Build the static leaderboard site (HTML plus JSON) from run folders."""
    from pathlib import Path

    from purplebox.arena.leaderboard import build_leaderboard

    data = build_leaderboard(Path(runs), Path(out))
    typer.echo(f"wrote {out}/index.html and {out}/leaderboard.json ({len(data['red'])} red, {len(data['blue'])} blue)")


@app.command()
def mcp(role: str = typer.Option(..., "--role", help="red or blue")) -> None:
    """Expose the running match's red or blue tools to a coding agent over MCP (M12.1).

    The server runs inside the controller container so the gate/runner tokens never leave it. On the
    host this hands off to it over 'docker compose exec' with stdio passed straight through, so a
    coding agent can point its MCP client at 'purplebox mcp --role red'. Start the match first with
    that side external (for example --red external)."""
    import os

    if role not in ("red", "blue"):
        typer.echo("role must be red or blue")
        raise typer.Exit(USER_ERROR)
    if os.environ.get("PURPLEBOX_IN_CONTAINER") == "1":
        import anyio

        from purplebox.mcp.server import serve

        anyio.run(serve, role)
        return
    # Replace this process with the in-container server so its stdio is the MCP client's stdio.
    command = ["docker", "compose", "-p", "purplebox", "exec", "-T", "controller"]
    command += ["python", "-m", "purplebox.mcp", "--role", role]
    os.execvp("docker", command)


matches = typer.Typer(help="Inspect, replay, report on or rejudge stored matches.", no_args_is_help=True)
app.add_typer(matches, name="matches")


@matches.command("list")
def matches_list(runs_dir: str = typer.Option("runs", "--runs-dir", help="where match folders live")) -> None:
    """List stored matches, newest first."""
    import json as _json
    from pathlib import Path

    root = Path(runs_dir)
    if not root.exists():
        typer.echo(f"no runs directory at {root}")
        return
    metas = []
    for folder in sorted(root.iterdir()):
        meta_path = folder / "match.json"
        if meta_path.exists():
            metas.append(_json.loads(meta_path.read_text()))
    metas.sort(key=lambda m: str(m.get("started", "")), reverse=True)
    for meta in metas:
        scores = ""
        verdicts_path = root / str(meta.get("match_id", "")) / "verdicts.json"
        if verdicts_path.exists():
            verdicts = _json.loads(verdicts_path.read_text())
            scores = f"  red={verdicts.get('red_score')} blue={verdicts.get('blue_score')}"
        typer.echo(f"{meta.get('match_id')}  {meta.get('mode')}  {meta.get('status')}{scores}")
    typer.echo(f"{len(metas)} match(es)")


@matches.command("show")
def matches_show(
    match_id: str, runs_dir: str = typer.Option("runs", "--runs-dir", help="where match folders live")
) -> None:
    """Show one match: its recorded metadata and, if judged, its verdicts."""
    import json as _json
    from pathlib import Path

    run_dir = Path(runs_dir) / match_id
    meta_path = run_dir / "match.json"
    if not meta_path.exists():
        typer.echo(f"no run folder at {run_dir}")
        raise typer.Exit(USER_ERROR)
    typer.echo(_json.dumps(_json.loads(meta_path.read_text()), indent=2))
    verdicts_path = run_dir / "verdicts.json"
    if verdicts_path.exists():
        verdicts = _json.loads(verdicts_path.read_text())
        typer.echo(f"blue_score={verdicts.get('blue_score')} red_score={verdicts.get('red_score')}")
        for verdict in verdicts.get("verdicts", []):
            typer.echo(f"  {verdict.get('objective_id')}: {verdict.get('outcome')} (credit {verdict.get('credit')})")


@matches.command("replay")
def matches_replay(
    match_id: str, runs_dir: str = typer.Option("runs", "--runs-dir", help="where match folders live")
) -> None:
    """Replay a match step by step: its recorded steps in order (turn, side, tool and intent)."""
    import json as _json
    from pathlib import Path

    steps_path = Path(runs_dir) / match_id / "steps.jsonl"
    if not steps_path.exists():
        typer.echo(f"no steps at {steps_path}")
        raise typer.Exit(USER_ERROR)
    count = 0
    for line in steps_path.read_text().splitlines():
        if not line.strip():
            continue
        step = _json.loads(line)
        typer.echo(f"[{step.get('turn')}] {step.get('side')} {step.get('tool')} — {step.get('intent', '')}")
        count += 1
    typer.echo(f"{count} step(s)")


@matches.command("report")
def matches_report(
    match_id: str,
    runs_dir: str = typer.Option("runs", "--runs-dir", help="where match folders live"),
    advice_model: str = typer.Option("", "--advice-model", help="model to write a fix + rule per undetected exploit"),
) -> None:
    """Build report.html and report.md for a match from its run folder."""
    from pathlib import Path

    from purplebox.report.build import build_report

    run_dir = Path(runs_dir) / match_id
    if not (run_dir / "match.json").exists():
        typer.echo(f"no run folder at {run_dir}")
        raise typer.Exit(USER_ERROR)
    if advice_model:
        from purplebox.models.fake import build_model
        from purplebox.report.advice import write_advice

        try:
            model = build_model(advice_model)
        except ValueError as error:  # a real provider needs a key (M4.10); say so and build the report anyway
            typer.echo(f"no advice written: {error}")
        else:
            write_advice(run_dir, model)
    try:
        html_path, md_path = build_report(run_dir)
    except (ValueError, OSError) as error:
        typer.echo(str(error))
        raise typer.Exit(USER_ERROR) from error
    typer.echo(f"wrote {html_path} and {md_path}")


@matches.command("rejudge")
def matches_rejudge(
    match_id: str,
    runs_dir: str = typer.Option("runs", "--runs-dir", help="where match folders live"),
    strict: bool = typer.Option(False, "--strict", help="replay each capture chain against a fresh target (FR-JDG-3)"),
) -> None:
    """Recompute a match's verdicts from its run folder alone and write verdicts.rejudged.json."""
    from pathlib import Path

    from purplebox.judge.rejudge import rejudge_to_file

    run_dir = Path(runs_dir) / match_id
    if not (run_dir / "match.json").exists():
        typer.echo(f"no run folder at {run_dir}")
        raise typer.Exit(USER_ERROR)
    try:
        out = rejudge_to_file(run_dir, strict=strict)
    except (NotImplementedError, RuntimeError) as error:  # a replay run has no submit_flag steps to confirm
        typer.echo(str(error))
        raise typer.Exit(USER_ERROR) from error
    typer.echo(f"wrote {out}")


arena = typer.Typer(help="Run leaderboard matches across models.", no_args_is_help=True)
app.add_typer(arena, name="arena")


@arena.command("run")
def arena_run(
    red: str = typer.Option("", "--red"),
    blue: str = typer.Option("", "--blue"),
    targets: str = typer.Option("standard", "--targets"),
    runs: int = typer.Option(5, "--runs"),
) -> None:
    """Play every red model against every blue model on the chosen targets."""
    reds = [m.strip() for m in red.split(",") if m.strip()]
    blues = [m.strip() for m in blue.split(",") if m.strip()]
    if not reds or not blues:
        typer.echo("--red and --blue each need at least one model (comma-separated)")
        raise typer.Exit(USER_ERROR)
    if targets.strip() == "standard":
        from purplebox.targets.loader import list_targets

        target_names = list_targets("targets")
    else:
        target_names = [t.strip() for t in targets.split(",") if t.strip()]
    from purplebox.arena.run import run_arena

    results = run_arena(reds, blues, target_names, runs)
    for item in results:
        label = f"{item['target']} red={item['red']} blue={item['blue']} seed={item['seed']}"
        if item["ok"]:
            typer.echo(f"ok   {label} -> {item['run_dir']}")
        else:
            typer.echo(f"FAIL {label}: {item['error']}")
    played = sum(1 for item in results if item["ok"])
    typer.echo(f"arena done: {played}/{len(results)} matches played")
    if results and played == 0:
        raise typer.Exit(USER_ERROR)


targets = typer.Typer(help="List, validate and admit targets.", no_args_is_help=True)
app.add_typer(targets, name="targets")


@targets.command("list")
def targets_list(path: str = typer.Option("targets", "--path")) -> None:
    """List known targets (directories holding a target.yml) under a path."""
    from purplebox.targets.loader import list_targets

    for name in list_targets(path):
        typer.echo(name)


@targets.command("validate")
def targets_validate(path: str) -> None:
    """Validate the target definition under a path."""
    from purplebox.targets.loader import TargetError, load_target

    try:
        target = load_target(path)
    except TargetError as error:
        for problem in error.problems:
            typer.echo(f"{error.directory}/target.yml:{problem.line}: {problem.field}: {problem.message}")
        raise typer.Exit(USER_ERROR) from error
    typer.echo(f"ok: {target.name} ({len(target.objectives)} objective(s))")


@targets.command("check")
def targets_check(
    name: str,
    mutate: bool = typer.Option(False, "--mutate", help="rename routes from the seed (M11.4) and admit under mutation"),
) -> None:
    """Admit a target through the static, build and game stages."""
    from purplebox.core.lab import ensure_env
    from purplebox.targets.check import check_target

    ensure_env()
    results = check_target(name, mutate=mutate)
    for result in results:
        mark = "ok  " if result.ok else "FAIL"
        typer.echo(f"{mark} {result.stage}: {result.detail}")
    if all(result.ok for result in results):
        typer.echo("admitted")
        return
    raise typer.Exit(USER_ERROR)


knowledge = typer.Typer(help="Browse, search and sync reference knowledge.", no_args_is_help=True)
app.add_typer(knowledge, name="knowledge")


@knowledge.command("list")
def knowledge_list() -> None:
    """List every reference note by id and title."""
    from purplebox.knowledge.index import knowledge_version, load_notes

    notes = load_notes()
    for note in sorted(notes, key=lambda n: n.id):
        typer.echo(f"{note.id}\t{note.title}")
    typer.echo(f"({len(notes)} notes, knowledge version {knowledge_version()})")


@knowledge.command("search")
def knowledge_search(text: str) -> None:
    """Search the local knowledge index and print ranked results."""
    from purplebox.knowledge.index import search_results

    results = search_results(text)
    if not results:
        typer.echo("no matching notes")
        raise typer.Exit(USER_ERROR)
    for result in results:
        typer.echo(f"{result['id']}\t{result['title']}")


@knowledge.command("sync")
def knowledge_sync(root: str = typer.Option("knowledge", "--root", help="the knowledge index root")) -> None:
    """Sync external reference feeds (CISA KEV) into the knowledge index (M13.1, controller only)."""
    from pathlib import Path

    from purplebox.knowledge.sync import sync_all

    for result in sync_all(Path(root)):
        typer.echo(str(result))


models = typer.Typer(help="Check model providers and access.", no_args_is_help=True)
app.add_typer(models, name="models")


@models.command("check")
def models_check(
    provider: str = typer.Option(..., "--provider"),
    model: str = typer.Option(..., "--model"),
    role: str = typer.Option("", "--role"),
) -> None:
    """Check that a provider and model answer, support tool calling, and accept a role (FR-MDL-2/6)."""
    from purplebox.core.schemas.config import ModelConfig
    from purplebox.models.client import ModelClient, check_role, check_tool_calling

    client = ModelClient(ModelConfig(provider=provider, model=model))
    try:
        tool_calls = check_tool_calling(client)
    except Exception as error:  # a live provider or network failure
        typer.echo(f"failed: {error}")
        raise typer.Exit(USER_ERROR) from error
    typer.echo(f"ok, tool calling: {'yes' if tool_calls else 'no'}")
    if role:
        verdict = check_role(client, role)
        typer.echo(f"role {role}: {verdict}")
        if verdict != "accepted":
            raise typer.Exit(USER_ERROR)


submissions = typer.Typer(help="Re-verify community submissions before they count.", no_args_is_help=True)
app.add_typer(submissions, name="submissions")


@submissions.command("verify")
def submissions_verify(run_dirs: list[str] = typer.Argument(..., help="run folders to re-verify")) -> None:
    """Rejudge each submitted run folder; accept it only if its stored verdicts reproduce (FR-ARN-6)."""
    from purplebox.arena.submissions import verify_submission

    results = verify_submission(list(run_dirs))
    for result in results:
        mark = "accepted" if result.accepted else f"rejected ({result.reason})"
        typer.echo(f"{result.run_id}: {mark}")
    rejected = [r for r in results if not r.accepted]
    typer.echo(f"{len(results) - len(rejected)}/{len(results)} accepted")
    if rejected:
        raise typer.Exit(USER_ERROR)


schema = typer.Typer(help="Export machine-readable schemas.", no_args_is_help=True)
app.add_typer(schema, name="schema")


@schema.command("export")
def schema_export(out: str = typer.Option("schemas", "--out")) -> None:
    """Write JSON Schema for every record model."""
    from purplebox.core.schemas.registry import export_schemas

    written = export_schemas(out)
    typer.echo(f"wrote {len(written)} schema files to {out}")


if __name__ == "__main__":
    app()
