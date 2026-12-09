"""CLI for ClearFills Desk OS (paper & two-key live IBKR validation + firewall checks)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from clearfills_firewall import OrderType, PortfolioSnapshot, Side, TradeProposal

from .ibkr import IBKRExecutionAdapter, LiveExecutionSafetyError, validate_ibkr_connection
from .runtime import DeskConfig, DeskRuntime
from .sync import (
    DEFAULT_API_BASE,
    fetch_evm_wallet_snapshot,
    post_account_snapshot,
    sync_ibkr_to_cloud,
    sync_openadapt_snapshot_to_cloud,
)
from .telemetry import sanitize_text
from .worker import ApprovalWorker, DEFAULT_CLOUD_API_URL


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clearfills-desk",
        description="ClearFills Desk OS CLI — validate Paper/Live IBKR configs and run pre-trade checks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate DeskConfig YAML and IBKR fail-closed safety guards.")
    p_val.add_argument("--config", required=True, type=Path, help="Path to desk_rules YAML file.")

    p_chk = sub.add_parser("check-order", help="Evaluate a trade proposal against the desk's RiskPolicy.")
    p_chk.add_argument("--config", required=True, type=Path)
    p_chk.add_argument("--state-dir", default=Path(".clearfills_state"), type=Path)
    p_chk.add_argument("--symbol", required=True)
    p_chk.add_argument("--side", choices=["BUY", "SELL"], default="BUY")
    p_chk.add_argument("--qty", required=True, type=float)
    p_chk.add_argument("--limit", required=True, type=float)
    p_chk.add_argument("--stop", type=float, default=None)
    p_chk.add_argument("--nav", type=float, default=100_000.0)
    p_chk.add_argument("--session-entries", type=int, default=0)

    p_sync = sub.add_parser("sync", help="Sync IBKR, MetaMask/EVM, or OpenAdapt local snapshots to ClearFills Cloud.")
    p_sync.add_argument("source", choices=["ibkr", "evm", "file"])
    p_sync.add_argument("--api-key", default=None, help="ClearFills Cloud API key (or CLEARFILLS_API_KEY env).")
    p_sync.add_argument("--api-base", default=DEFAULT_API_BASE)
    p_sync.add_argument("--config", type=Path, default=None, help="DeskConfig YAML (for source=ibkr).")
    p_sync.add_argument("--state-dir", type=Path, default=Path(".clearfills_state"))
    p_sync.add_argument("--address", default=None, help="Public 0x EVM/MetaMask address (for source=evm).")
    p_sync.add_argument("--chain", default="ethereum", help="EVM chain (ethereum, base, arbitrum).")
    p_sync.add_argument("--input", type=Path, default=None, help="Local JSON snapshot path (for source=file).")
    p_sync.add_argument("--name", default="Account", help="Human account label.")
    p_sync.add_argument("--entity", default="personal", choices=["personal", "corporate", "holdco", "joint", "trust"])

    p_watch = sub.add_parser(
        "watch",
        help="Poll ClearFills Cloud for 1-Tap approved IBKR orders and execute with fresh Ed25519 attestations.",
    )
    p_watch.add_argument("--config", required=True, type=Path, help="Path to desk_rules YAML file.")
    p_watch.add_argument("--state-dir", type=Path, default=Path(".clearfills_state"))
    p_watch.add_argument("--interval", type=float, default=3.0, help="Poll interval in seconds (default: 3.0).")
    p_watch.add_argument(
        "--max-slippage-bps",
        type=float,
        default=50.0,
        help="Maximum allowed deviation in basis points from approved limit_price (default: 50.0).",
    )
    p_watch.add_argument("--once", action="store_true", help="Run a single poll cycle and exit.")
    p_watch.add_argument("--dry-run", action="store_true", help="Validate quotes & mint attestations without submitting orders.")
    p_watch.add_argument(
        "--watchdog",
        action="store_true",
        help="Run the post-trade Orphan-Stop Watchdog on every poll cycle.",
    )
    p_watch.add_argument(
        "--halt-on-orphan",
        action="store_true",
        help="Trip KillSwitch if --watchdog detects an uncovered non-exempt position.",
    )

    p_init = sub.add_parser(
        "init",
        help="Write a generic clearfills.desk/v1 spec (and optionally a private tighten-only overlay).",
    )
    p_init.add_argument("--output", type=Path, default=Path("desk.yaml"), help="Spec path (default: desk.yaml).")
    p_init.add_argument(
        "--overlay",
        type=Path,
        default=None,
        help="Also write a private overlay example (mode 0600), e.g. desk.private.yaml.",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files.")
    p_init.add_argument(
        "--kit",
        type=Path,
        default=None,
        metavar="DIR",
        help="Scaffold a four-role starter desk (Scout/Strategist/Risk Officer/Trader prompts, spec, MCP wiring) in DIR. Paper only.",
    )
    p_init.add_argument("--live", action="store_true", help="With --kit: also write a live execution config (needs --accept-live-risk).")
    p_init.add_argument(
        "--accept-live-risk",
        action="store_true",
        help="Confirm you understand live orders can lose real money. Runtime still needs ibkr.allow_live and CLEARFILLS_ALLOW_LIVE=1.",
    )

    p_cc = sub.add_parser(
        "check-config",
        help="Validate a clearfills.desk/v1 spec plus tighten-only overlays (fail closed) and print the compiled summary.",
    )
    p_cc.add_argument("spec", type=Path, help="Base spec (safe to publish).")
    p_cc.add_argument(
        "--overlay",
        type=Path,
        action="append",
        default=[],
        help="Private overlay merged over the spec; may only tighten. Repeatable, applied in order.",
    )
    p_cc.add_argument("--strict", action="store_true", help="Refuse RiskPolicy fields left to ClearFills defaults.")
    p_cc.add_argument("--public", action="store_true", help="Refuse account ids, tokens and hostnames in the base spec.")
    p_cc.add_argument("--today", default=None, help="Evaluate sleeve expiry as of this ISO date (default: today).")

    args = parser.parse_args(argv)

    if args.command == "init" and args.kit is not None:
        from .starter_kit import DISCLAIMER, LiveOptInRequired, write_kit

        try:
            written = write_kit(args.kit, force=args.force, live=args.live, accept_live_risk=args.accept_live_risk)
        except LiveOptInRequired as exc:
            print(json.dumps({"error": str(exc)}))
            return 2
        except FileExistsError as exc:
            print(json.dumps({"error": f"{exc} exists (use --force to overwrite)"}))
            return 1
        print(json.dumps({"written": [str(p) for p in written], "mode": "live-opt-in" if args.live else "paper",
                          "disclaimer": DISCLAIMER}, indent=2))
        return 0

    if args.command == "init" and (args.live or args.accept_live_risk):
        print(json.dumps({"error": "--live/--accept-live-risk only apply with --kit DIR"}))
        return 2

    if args.command == "init":
        from .spec import write_example

        try:
            written = write_example(args.output, args.overlay, force=args.force)
        except FileExistsError as exc:
            print(json.dumps({"error": f"{exc} exists (use --force to overwrite)"}))
            return 1
        print(json.dumps({"written": [str(p) for p in written]}, indent=2))
        return 0

    if args.command == "check-config":
        from datetime import date as _date

        from .spec import DeskSpecError, load_desk_spec

        try:
            today = _date.fromisoformat(args.today) if args.today else None
            compiled = load_desk_spec(
                args.spec, args.overlay, today=today, strict=args.strict, public=args.public
            )
        except DeskSpecError as exc:
            print(json.dumps({"valid": False, "errors": [sanitize_text(e) for e in exc.errors]}, indent=2))
            return 2
        except (OSError, ValueError) as exc:
            print(json.dumps({"valid": False, "errors": [sanitize_text(str(exc))]}, indent=2))
            return 2
        print(json.dumps(compiled.summary(), indent=2, default=str))
        return 0


    if args.command == "watch":
        api_key = os.environ.get("CLEARFILLS_API_KEY", "").strip()
        if not api_key:
            print(json.dumps({"error": "CLEARFILLS_API_KEY environment variable is required"}))
            return 2
        api_url = (os.environ.get("CLEARFILLS_API_URL", DEFAULT_CLOUD_API_URL) or DEFAULT_CLOUD_API_URL).strip()
        cfg = DeskConfig.from_yaml(args.config)
        rt = DeskRuntime(cfg, state_dir=args.state_dir)
        adapter = IBKRExecutionAdapter(rt)
        worker = ApprovalWorker(
            adapter=adapter,
            api_key=api_key,
            api_url=api_url,
            max_slippage_bps=args.max_slippage_bps,
            dry_run=args.dry_run,
            check_orphan_stops=args.watchdog,
            halt_on_orphan_stop=args.halt_on_orphan,
        )
        if args.once:
            results = worker.poll_once()
            print(json.dumps(results, indent=2, default=str))
            return 0
        worker.run_forever(poll_interval_sec=args.interval)
        return 0

    if args.command == "sync":
        api_key = (args.api_key or os.environ.get("CLEARFILLS_API_KEY", "")).strip()
        if not api_key:
            print(json.dumps({"error": "CLEARFILLS_API_KEY or --api-key is required"}))
            return 2
        if args.source == "ibkr":
            if not args.config:
                print(json.dumps({"error": "--config is required for sync ibkr"}))
                return 2
            cfg = DeskConfig.from_yaml(args.config)
            rt = DeskRuntime(cfg, state_dir=args.state_dir)
            adapter = IBKRExecutionAdapter(rt)
            res = sync_ibkr_to_cloud(adapter, api_key=api_key, api_base=args.api_base, account_name=args.name, entity=args.entity)
            print(json.dumps(res, indent=2))
            return 0
        if args.source == "evm":
            if not args.address:
                print(json.dumps({"error": "--address is required for sync evm"}))
                return 2
            snap = fetch_evm_wallet_snapshot(args.address, chain=args.chain, account_name=args.name, entity=args.entity)
            res = post_account_snapshot(snap, api_key=api_key, api_base=args.api_base)
            print(json.dumps(res, indent=2))
            return 0
        if args.source == "file":
            if not args.input:
                print(json.dumps({"error": "--input is required for sync file"}))
                return 2
            res = sync_openadapt_snapshot_to_cloud(args.input, api_key=api_key, api_base=args.api_base)
            print(json.dumps(res, indent=2))
            return 0
        return 1

    cfg = DeskConfig.from_yaml(args.config)

    if args.command == "validate":
        mode = "live" if cfg.execution_mode == "live" else "paper"
        try:
            validate_ibkr_connection(cfg.ibkr, mode)
        except LiveExecutionSafetyError as exc:
            print(json.dumps({"valid": False, "mode": mode, "error": sanitize_text(str(exc))}))
            return 2
        summary = {
            "valid": True,
            "desk_id": cfg.desk_id,
            "execution_mode": cfg.execution_mode,
            "venue": cfg.venue,
            "ibkr_host": cfg.ibkr.host,
            "ibkr_port": cfg.ibkr.port,
            "account_configured": bool(cfg.ibkr.account_id),
            "allow_live": cfg.ibkr.allow_live,
            "max_total_heat_pct": cfg.risk.max_total_heat_pct,
            "max_entries_per_session": cfg.risk.max_entries_per_session,
        }
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "check-order":
        rt = DeskRuntime(config=cfg, state_dir=args.state_dir)
        proposal = TradeProposal(
            agent_id="cli",
            venue=cfg.venue,
            symbol=args.symbol,
            side=Side(args.side),
            order_type=OrderType.LIMIT,
            quantity=args.qty,
            limit_price=args.limit,
            stop_price=args.stop,
        )
        portfolio = PortfolioSnapshot(
            nav_usd=args.nav,
            cash_usd=args.nav,
            session_entries=args.session_entries,
        )
        decision = rt.evaluate_proposal(proposal, portfolio)
        out = {
            "approved": decision.approved,
            "status": decision.status.value,
            "reason_codes": decision.reason_codes,
            "attestation_id": decision.attestation.attestation_id if decision.attestation else None,
        }
        print(json.dumps(out, indent=2))
        return 0 if decision.approved else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
