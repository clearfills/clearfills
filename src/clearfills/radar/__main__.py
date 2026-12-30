"""CLI entry point: clearfills radar [run|watchlist]."""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import click

from clearfills.radar.output import load_latest_radar_watchlist
from clearfills.radar.pipeline import run_daily_radar
from clearfills.radar.sessions import RadarPriceError, resolve_radar_session


@click.group("radar")
def cli() -> None:
    """Daily Opportunity Radar CLI."""


def _workspace(workspace_root: str | None, user: str | None):
    if not workspace_root and not user:
        return None
    if not (workspace_root and user):
        raise click.UsageError("--workspace-root and --user must be given together")
    from clearfills.workspace import UserContentStore

    return UserContentStore(Path(workspace_root)).for_user(user, ensure=True)


_WS_ROOT_OPT = click.option("--workspace-root", default=None, help="UserContentStore base directory")
_WS_USER_OPT = click.option("--user", default=None, help="User ID whose workspace to read/write")


@cli.command("run")
@_WS_ROOT_OPT
@_WS_USER_OPT
@click.option("--date", "as_of_str", default=None, help="As-of date YYYY-MM-DD, resolved to a completed US session (default: latest completed US session)")
@click.option("--weights", "weights_path", default=None, help="Optional weights JSON path")
@click.option("--output-dir", default=None, help="Override output directory")
@click.option("--social/--no-social", default=False, help="Enable xAI X-velocity lookups on top 10")
@click.option("--enrich-limit", default=90, show_default=True, help="Stage-2 deep enrichment pool size")
@click.option("--max-universe", default=None, type=int, help="Cap universe size (testing/fast runs)")
@click.option("--require-multi-signal", is_flag=True, default=False, help="Precision filter: require >=2 independent signal families")
@click.option("--no-watchlist-hook", is_flag=True, help="Do not update desk/watchlists/radar_latest.*")
@click.option("--json", "as_json", is_flag=True, help="Print JSON summary to stdout")
def run_cmd(
    workspace_root: str | None,
    user: str | None,
    as_of_str: str | None,
    weights_path: str | None,
    output_dir: str | None,
    social: bool,
    enrich_limit: int,
    max_universe: int | None,
    require_multi_signal: bool,
    no_watchlist_hook: bool,
    as_json: bool,
) -> None:
    """Run the daily Opportunity Radar and write YYYYMMDD.json + YYYYMMDD.md."""
    try:
        resolved = resolve_radar_session(date.fromisoformat(as_of_str) if as_of_str else None)
    except (RadarPriceError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    ws = _workspace(workspace_root, user)
    try:
        report = run_daily_radar(
            workspace=ws,
            as_of=date.fromisoformat(as_of_str) if as_of_str else resolved,
            weights_path=weights_path,
            output_dir=Path(output_dir) if output_dir else None,
            write_outputs=True,
            update_watchlist_hook=not no_watchlist_hook,
            enable_social=social,
            enrich_limit=enrich_limit,
            max_universe=max_universe,
            require_multi_signal=require_multi_signal,
        )
    except RadarPriceError as exc:
        raise click.ClickException(str(exc)) from exc
    if as_json:
        click.echo(json.dumps(report.to_dict(), indent=2))
        return

    trig = report.metadata.get("stage1_triggers") or {}
    click.echo(
        f"Radar v2 {report.as_of.isoformat()}: scanned {report.universe_size} US stocks, "
        f"{report.liquid_count} liquid, {len(report.takeover_excluded)} M&A excluded, "
        f"Stage-1 triggers={trig}, top {len(report.candidates)} ranked."
    )
    for c in report.candidates[:10]:
        click.echo(
            f"  #{c.rank:2d} {c.ticker:6s} [{c.category:28s}] score={c.composite_score:.3f} "
            f"${c.price:7.2f} | {c.evidence_summary[:95]}"
        )


@cli.command("watchlist")
@_WS_ROOT_OPT
@_WS_USER_OPT
@click.option("--json", "as_json", is_flag=True)
def watchlist_cmd(workspace_root: str | None, user: str | None, as_json: bool) -> None:
    """Inspect the latest downstream agent radar watchlist hook."""
    data = load_latest_radar_watchlist(workspace=_workspace(workspace_root, user))
    if as_json:
        click.echo(json.dumps(data, indent=2))
        return
    click.echo(f"Latest radar watchlist as_of={data.get('as_of')}, candidates={len(data.get('candidates', []))}")
    for c in data.get("candidates", [])[:10]:
        click.echo(f"  #{c['rank']:2d} {c['ticker']:6s} [{c['category']}] score={c['composite_score']:.3f}")


def main(argv: list[str] | None = None) -> int:
    """Entry point used by the clearfills radar command; returns a process exit code."""
    try:
        cli.main(args=list(argv) if argv is not None else None, prog_name="clearfills radar", standalone_mode=False)
    except click.exceptions.Exit as exc:
        return int(exc.exit_code)
    except click.ClickException as exc:
        exc.show()
        return int(exc.exit_code)
    except click.Abort:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
