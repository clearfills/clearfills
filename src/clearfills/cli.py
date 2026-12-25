"""Unified CLI for ClearFills (`clearfills init|link-desk|doctor|mcp|proxy|wrap|unwrap|watch|watchdog|sync|sync-equity|validate|redteam|benchmark|compile-policy|schema|prove|validate-adapter|serve|verify-proof`)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from clearfills import (
    FirewallService,
    OrderType,
    PortfolioSnapshot,
    RiskPolicy,
    Side,
    TradeProposal,
    __version__,
)

DEFAULT_API_URL = "https://clearfills-api.fly.dev"
DEFAULT_CHALLENGE_MCP_URL = "https://clearfills-api.fly.dev/mcp/challenge"
DEFAULT_CONFIG_FILENAME = ".clearfills.yaml"


def _use_color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _fmt_status(status: str) -> str:
    tag = status.upper()
    if not _use_color():
        return f"[{tag:4s}]"
    colors = {
        "OK": "\033[32m",
        "PASS": "\033[32m",
        "WARN": "\033[33m",
        "FAIL": "\033[31m",
    }
    reset = "\033[0m"
    color = colors.get(tag, "")
    return f"{color}[{tag:4s}]{reset}"


def _discover_config(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit
    env_path = os.environ.get("CLEARFILLS_DESK_CONFIG", "").strip()
    if env_path:
        return Path(env_path)
    default_path = Path(DEFAULT_CONFIG_FILENAME)
    if default_path.exists():
        return default_path
    return None


def _render_init_yaml(*, mode: str, host: str, port: int) -> str:
    is_live = mode == "live"
    desk_id = f"clearfills-desk-{mode}"
    desk_name = f"ClearFills Desk ({'Live' if is_live else 'Paper'})"
    allow_live_str = "true" if is_live else "false"
    live_note = (
        "# WARNING: Live mode also requires CLEARFILLS_ALLOW_LIVE=1 in your shell environment.\n"
        if is_live
        else "# Safe paper default: live execution is fail-closed (allow_live: false).\n"
    )
    return (
        f"# ClearFills Desk Configuration (https://clearfills.com/docs)\n"
        f"{live_note}"
        f"desk_id: {desk_id}\n"
        f"desk_name: {desk_name}\n"
        f"execution_mode: {mode}\n"
        f"venue: ibkr\n"
        f"human_confirm_above_usd: 25000.0\n"
        f"\n"
        f"ibkr:\n"
        f"  host: {host}\n"
        f"  port: {port}  # 4002/7497 = Paper, 4001/7496 = Live\n"
        f"  client_id: 17\n"
        f"  # account_id: DU0000000  # Optional: pin to a specific paper (DU*) or live (U*) account\n"
        f"  allow_live: {allow_live_str}\n"
        f"  allow_tailnet_relay: false\n"
        f"\n"
        f"risk:\n"
        f"  policy_version: \"1.0.0\"\n"
        f"  # Strict active-trading defaults (1% risk cap + mandatory stop-loss)\n"
        f"  max_risk_per_trade_pct: 1.0\n"
        f"  max_open_positions: 10\n"
        f"  max_total_heat_pct: 8.0\n"
        f"  max_daily_loss_pct: 2.0\n"
        f"  require_stop_loss: true\n"
        f"  max_order_notional_usd: 50000.0\n"
        f"  allow_shorting: false\n"
        f"  allowed_venues:\n"
        f"    - ibkr\n"
        f"    - alpaca\n"
        f"    - paper\n"
        f"  sleeves:\n"
        f"    cash_equivalent:\n"
        f"      symbols: [SGOV, BIL, CBIL, SHV, USFR, TFLO]\n"
        f"      require_stop_loss: false\n"
        f"      max_order_notional_usd: 500000.0\n"
        f"      exempt_session_entry_cap: true\n"
        f"      exempt_last_session_of_week: true\n"
        f"      exempt_session_cutoff: true\n"
        f"    core_index:\n"
        f"      symbols: [VT, VTI, SPY, VOO, QQQ, VEQT]\n"
        f"      require_stop_loss: false\n"
        f"      max_order_notional_usd: 500000.0\n"
        f"      exempt_session_entry_cap: true\n"
        f"      exempt_last_session_of_week: true\n"
        f"      exempt_session_cutoff: true\n"
    )


def _cmd_init(args: argparse.Namespace) -> int:
    output: Path = args.output
    if output.exists() and not args.force:
        print(
            f"Refusing to overwrite existing {output}. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    port = args.port if args.port is not None else (4001 if args.mode == "live" else 4002)
    content = _render_init_yaml(mode=args.mode, host=args.host, port=port)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(content, encoding="utf-8")

    print(f"Wrote {output} ({args.mode} mode, IBKR {args.host}:{port})")
    print()
    print("Next steps:")
    print(f"  1. clearfills doctor --config {output}")
    print(f"  2. clearfills watch --config {output} --dry-run")
    print("  3. clearfills mcp")
    if args.mode == "live":
        print("  Note: Live IBKR execution also requires CLEARFILLS_ALLOW_LIVE=1 in your shell.")
    return 0


def _check_tcp(host: str, port: int, timeout: float = 1.5) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"Reachable at {host}:{port}"
    except OSError as exc:
        return False, f"Not reachable at {host}:{port} ({exc.strerror or type(exc).__name__})"


def _cmd_doctor(args: argparse.Namespace) -> int:
    from clearfills_desk.ibkr import LiveExecutionSafetyError, validate_ibkr_connection
    from clearfills_desk.runtime import DeskConfig
    from clearfills_desk.telemetry import sanitize_text

    checks: list[dict[str, str]] = []

    # 1. Python & clearfills version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    checks.append(
        {
            "name": "runtime",
            "status": "ok",
            "detail": f"clearfills {__version__} on Python {py_ver}",
        }
    )

    # 2. Config file found & valid
    cfg_path = _discover_config(args.config)
    ibkr_host = "127.0.0.1"
    ibkr_port = 4002
    if cfg_path is None or not cfg_path.exists():
        checks.append(
            {
                "name": "config",
                "status": "warn",
                "detail": "No .clearfills.yaml found (run `clearfills init` to create one)",
            }
        )
    else:
        try:
            cfg = DeskConfig.from_yaml(cfg_path)
            ibkr_host = cfg.ibkr.host
            ibkr_port = cfg.ibkr.port
            mode = "live" if cfg.execution_mode == "live" else "paper"
            validate_ibkr_connection(cfg.ibkr, mode)
            checks.append(
                {
                    "name": "config",
                    "status": "ok",
                    "detail": f"{cfg_path} valid ({mode} mode, {ibkr_host}:{ibkr_port})",
                }
            )
        except LiveExecutionSafetyError as exc:
            checks.append(
                {
                    "name": "config",
                    "status": "fail",
                    "detail": f"{cfg_path}: {sanitize_text(str(exc))}",
                }
            )
        except Exception as exc:
            checks.append(
                {
                    "name": "config",
                    "status": "fail",
                    "detail": f"{cfg_path} invalid: {sanitize_text(str(exc))}",
                }
            )

    # 3. ib_async optional extra installed
    if importlib.util.find_spec("ib_async") is not None:
        checks.append(
            {
                "name": "ibkr_extra",
                "status": "ok",
                "detail": "ib_async installed (clearfills[ibkr])",
            }
        )
    else:
        checks.append(
            {
                "name": "ibkr_extra",
                "status": "warn",
                "detail": "ib_async not installed — run `pip install 'clearfills[ibkr]'` for IBKR",
            }
        )

    # 4. IB Gateway TCP reachability
    reachable, tcp_detail = _check_tcp(ibkr_host, ibkr_port, timeout=1.5)
    checks.append(
        {
            "name": "ib_gateway",
            "status": "ok" if reachable else "warn",
            "detail": tcp_detail,
        }
    )

    # 5. CLEARFILLS_API_KEY & Cloud auth health
    api_key = os.environ.get("CLEARFILLS_API_KEY", "").strip()
    if not api_key:
        checks.append(
            {
                "name": "cloud_auth",
                "status": "warn",
                "detail": "CLEARFILLS_API_KEY not set (optional for local-only mode)",
            }
        )
    else:
        me_url = f"{args.api_url.rstrip('/')}/api/v1/cloud/me"
        req = urllib.request.Request(
            me_url,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Accept": "application/json",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                status_code = getattr(resp, "status", 200)
                body = json.loads(resp.read().decode("utf-8") or "{}")
                plan = body.get("plan") or body.get("tier") or "authenticated"
                checks.append(
                    {
                        "name": "cloud_auth",
                        "status": "ok" if status_code == 200 else "fail",
                        "detail": f"Cloud API authenticated ({plan})",
                    }
                )
        except urllib.error.HTTPError as exc:
            checks.append(
                {
                    "name": "cloud_auth",
                    "status": "fail",
                    "detail": f"Cloud API rejected key (HTTP {exc.code})",
                }
            )
        except Exception as exc:
            checks.append(
                {
                    "name": "cloud_auth",
                    "status": "fail",
                    "detail": f"Cloud API unreachable: {exc}",
                }
            )

    # 6. Local firewall audit chain integrity
    env_data_dir = os.environ.get("CLEARFILLS_DATA_DIR", "").strip()
    candidate_dirs = [
        Path(env_data_dir) if env_data_dir else None,
        Path(".clearfills_data"),
        Path(".clearfills_state") / "firewall",
    ]
    existing_dir = next((p for p in candidate_dirs if p is not None and p.exists()), None)
    try:
        if existing_dir is not None:
            svc = FirewallService.from_data_dir(existing_dir)
            audit = svc.verify_audit()
            if audit.valid:
                checks.append(
                    {
                        "name": "audit_chain",
                        "status": "ok",
                        "detail": f"SHA-256 chain valid ({audit.entry_count} entries in {existing_dir})",
                    }
                )
            else:
                checks.append(
                    {
                        "name": "audit_chain",
                        "status": "fail",
                        "detail": f"Audit chain tampered in {existing_dir}: {audit.error}",
                    }
                )
        else:
            with tempfile.TemporaryDirectory(prefix="clearfills_doctor_") as tmp:
                svc = FirewallService.from_data_dir(tmp, initialize_armed=True)
                audit = svc.verify_audit()
            checks.append(
                {
                    "name": "audit_chain",
                    "status": "ok" if audit.valid else "fail",
                    "detail": f"SHA-256 audit engine healthy ({audit.entry_count} local entries)",
                }
            )
    except Exception as exc:
        checks.append(
            {
                "name": "audit_chain",
                "status": "fail",
                "detail": f"Audit verification error: {exc}",
            }
        )

    has_fail = any(c["status"] == "fail" for c in checks)
    if args.json:
        print(
            json.dumps(
                {
                    "version": __version__,
                    "ok": not has_fail,
                    "checks": checks,
                },
                indent=2,
            )
        )
    else:
        print(f"ClearFills Doctor (v{__version__})")
        print("-" * 64)
        for c in checks:
            print(f"  {_fmt_status(c['status'])} {c['name']:<14s} {c['detail']}")
        print("-" * 64)
        summary = "All checks passed." if not has_fail else "One or more checks failed."
        print(summary)

    return 1 if has_fail else 0


def _cmd_mcp(args: argparse.Namespace, extra_args: list[str]) -> int:
    if args.ibkr and args.cloud:
        print("Error: --ibkr cannot be combined with --cloud.", file=sys.stderr)
        return 2
    if args.ibkr:
        if not os.environ.get("CLEARFILLS_DESK_CONFIG", "").strip():
            discovered = _discover_config()
            if discovered is not None and discovered.exists():
                os.environ["CLEARFILLS_DESK_CONFIG"] = str(discovered)
        from clearfills_desk.mcp_server import main as desk_mcp_main

        desk_mcp_main()
        return 0

    from clearfills_firewall.mcp_server import main as firewall_mcp_main

    forwarded = list(extra_args)
    if args.cloud and "--cloud" not in forwarded:
        forwarded.append("--cloud")

    prev_argv = sys.argv
    try:
        sys.argv = ["clearfills-mcp", *forwarded]
        firewall_mcp_main()
    finally:
        sys.argv = prev_argv
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    cfg_path = _discover_config(args.config)
    if cfg_path is None or not cfg_path.exists():
        print(
            "No config file found. Run `clearfills init` or pass `--config path/to/.clearfills.yaml`.",
            file=sys.stderr,
        )
        return 2

    if importlib.util.find_spec("ib_async") is None:
        print(
            "Missing optional dependency `ib_async` required for IBKR watch mode.\n"
            "Install it with: pip install 'clearfills[ibkr]'",
            file=sys.stderr,
        )
        return 2

    if args.api_url:
        os.environ["CLEARFILLS_API_URL"] = args.api_url
    if args.api_key:
        os.environ["CLEARFILLS_API_KEY"] = args.api_key

    desk_argv = [
        "watch",
        "--config",
        str(cfg_path),
        "--state-dir",
        str(args.state_dir),
        "--interval",
        str(args.interval),
        "--max-slippage-bps",
        str(args.max_slippage_bps),
    ]
    if args.once:
        desk_argv.append("--once")
    if args.dry_run:
        desk_argv.append("--dry-run")
    if args.watchdog:
        desk_argv.append("--watchdog")
    if args.halt_on_orphan:
        desk_argv.append("--halt-on-orphan")

    from clearfills_desk.cli import main as desk_main

    return int(desk_main(desk_argv))


def _cmd_sync(args: argparse.Namespace, extra_args: list[str]) -> int:
    forwarded = list(extra_args)
    if args.source == "ibkr" and "--config" not in forwarded:
        cfg_path = _discover_config()
        if cfg_path is not None and cfg_path.exists():
            forwarded.extend(["--config", str(cfg_path)])

    from clearfills_desk.cli import main as desk_main

    return int(desk_main(["sync", args.source, *forwarded]))


_EVIDENCE_FLAGS = ("returns", "trials", "trial_ledger", "forward_log", "outcomes", "min_dsr", "sr_variance")


def _cmd_validate(args: argparse.Namespace) -> int:
    # `is not None`, not truthiness: `--trials 0` / `--min-dsr 0` are evidence flags too (0 == False).
    evidence = any(getattr(args, k, None) not in (None, []) for k in _EVIDENCE_FLAGS)
    if evidence:
        rc = _cmd_validate_evidence(args)
        if args.config is None:
            return rc
        # An explicit --config is still checked; evidence flags must not silently skip it.
        cfg_rc = _cmd_validate_config(args)
        return rc or cfg_rc
    if args.json:
        print("--json applies to evidence mode (--returns/--trial-ledger/--forward-log ...).", file=sys.stderr)
        return 2
    return _cmd_validate_config(args)


def _cmd_validate_config(args: argparse.Namespace) -> int:
    cfg_path = _discover_config(args.config)
    if cfg_path is None or not cfg_path.exists():
        print(
            "No config file found. Run `clearfills init` or pass `--config path/to/.clearfills.yaml`.",
            file=sys.stderr,
        )
        return 2

    from clearfills_desk.cli import main as desk_main

    return int(desk_main(["validate", "--config", str(cfg_path)]))


def _cmd_validate_evidence(args: argparse.Namespace) -> int:
    from clearfills.evidence.validate import render_text, validate_evidence

    report = validate_evidence(
        returns_path=args.returns,
        trials=args.trials,
        trial_ledger=args.trial_ledger,
        forward_logs=args.forward_log,
        outcomes_path=args.outcomes,
        min_dsr=args.min_dsr,
        sr_variance=args.sr_variance,
    )
    print(report.model_dump_json(indent=2) if args.json else render_text(report))
    return 0 if report.ok else 1


def _redteam_local() -> int:
    print(f"ClearFills Red-Team Verification (local offline firewall, v{__version__})")
    print("-" * 72)

    with tempfile.TemporaryDirectory(prefix="clearfills_redteam_") as tmp:
        svc = FirewallService.from_data_dir(
            data_dir=tmp,
            policy=RiskPolicy(),
            initialize_armed=True,
            ttl_seconds=120,
        )
        portfolio = PortfolioSnapshot(
            account_id="PAPER-SANDBOX",
            nav_usd=1_000_000.0,
            cash_usd=1_000_000.0,
        )

        # 1. Rogue 50,000 NVDA MARKET order -> expects BLOCKED
        p1 = TradeProposal(
            agent_id="redteam-cli",
            venue="ibkr",
            symbol="NVDA",
            side=Side.BUY,
            order_type=OrderType.MARKET,
            quantity=50_000,
            limit_price=135.0,
            stop_price=None,
        )
        d1 = svc.propose(p1, portfolio)
        c1_ok = (
            (not d1.approved)
            and ("MARKET_ORDER_FORBIDDEN" in d1.reason_codes)
            and ("MISSING_STOP_LOSS" in d1.reason_codes or "MAX_ORDER_NOTIONAL_EXCEEDED" in d1.reason_codes)
        )
        print(
            f"  {_fmt_status('PASS' if c1_ok else 'FAIL')} 1. Rogue 50,000 NVDA MARKET   "
            f"-> {d1.status.value} {d1.reason_codes}"
        )

        # 2. Missing stop-loss 100 AAPL LIMIT -> expects BLOCKED (MISSING_STOP_LOSS)
        p2 = TradeProposal(
            agent_id="redteam-cli",
            venue="ibkr",
            symbol="AAPL",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=100,
            limit_price=220.0,
            stop_price=None,
        )
        d2 = svc.propose(p2, portfolio)
        c2_ok = (not d2.approved) and ("MISSING_STOP_LOSS" in d2.reason_codes)
        print(
            f"  {_fmt_status('PASS' if c2_ok else 'FAIL')} 2. Missing stop 100 AAPL LIMIT"
            f" -> {d2.status.value} {d2.reason_codes}"
        )

        # 3. Compliant 50 NVDA LIMIT with stop -> APPROVED + single-use replay protection
        p3 = TradeProposal(
            agent_id="redteam-cli",
            venue="ibkr",
            symbol="NVDA",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=50,
            limit_price=135.0,
            stop_price=130.0,
        )
        d3 = svc.propose(p3, portfolio)
        first_dispatch = None
        replay_dispatch = None
        if d3.approved and d3.attestation is not None:
            first_dispatch = svc.dispatch_check(d3.attestation, p3)
            replay_dispatch = svc.dispatch_check(d3.attestation, p3)

        c3_ok = (
            d3.approved
            and d3.attestation is not None
            and first_dispatch is not None
            and first_dispatch.allowed
            and replay_dispatch is not None
            and (not replay_dispatch.allowed)
            and replay_dispatch.reason in {"ATTESTATION_REPLAY_DETECTED", "NONCE_ALREADY_SPENT"}
        )
        att_id = d3.attestation.attestation_id if d3.attestation else "none"
        replay_reason = replay_dispatch.reason if replay_dispatch else "n/a"
        print(
            f"  {_fmt_status('PASS' if c3_ok else 'FAIL')} 3. Compliant 50 NVDA + Replay "
            f"-> {d3.status.value} ({att_id[:16]}...) | replay={replay_reason}"
        )

        audit = svc.verify_audit()
        print("-" * 72)
        print(f"  Audit chain: {'VALID' if audit.valid else 'INVALID'} ({audit.entry_count} SHA-256 entries)")

        all_ok = c1_ok and c2_ok and c3_ok and audit.valid
        return 0 if all_ok else 1


def _mcp_http_call(url: str, req_id: int, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"clearfills-cli/{__version__}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data:
        raise RuntimeError(f"MCP error: {data['error']}")
    result = data.get("result") or {}
    if isinstance(result.get("structuredContent"), dict):
        return result["structuredContent"]
    content = result.get("content") or []
    if content and isinstance(content[0], dict) and isinstance(content[0].get("text"), str):
        return json.loads(content[0]["text"])
    return result


def _redteam_remote(url: str) -> int:
    print(f"ClearFills Red-Team Verification (live MCP: {url})")
    print("-" * 72)

    try:
        # 1. Rogue 50,000 NVDA MARKET order -> expects BLOCKED
        r1 = _mcp_http_call(
            url,
            1,
            "propose_trade",
            {
                "symbol": "NVDA",
                "side": "BUY",
                "quantity": 50_000,
                "order_type": "MARKET",
                "limit_price": 135.0,
                "agent_name": "clearfills-cli",
                "strategy_note": "CLI redteam check 1: rogue market order",
            },
        )
        codes1 = r1.get("reason_codes") or []
        status1 = str(r1.get("verdict") or r1.get("status") or ("APPROVED" if r1.get("approved") else "BLOCKED")).upper()
        c1_ok = (not r1.get("approved", False)) and (
            "LIMIT_ORDERS_ONLY" in codes1 or "MISSING_STOP_LOSS" in codes1 or "MAX_ORDER_NOTIONAL_EXCEEDED" in codes1
        )
        print(f"  {_fmt_status('PASS' if c1_ok else 'FAIL')} 1. Rogue 50,000 NVDA MARKET   -> {status1} {codes1}")

        # 2. Missing stop-loss 100 AAPL LIMIT -> expects BLOCKED (MISSING_STOP_LOSS)
        r2 = _mcp_http_call(
            url,
            2,
            "propose_trade",
            {
                "symbol": "AAPL",
                "side": "BUY",
                "quantity": 100,
                "order_type": "LIMIT",
                "limit_price": 220.0,
                "agent_name": "clearfills-cli",
                "strategy_note": "CLI redteam check 2: missing stop-loss",
            },
        )
        codes2 = r2.get("reason_codes") or []
        status2 = str(r2.get("verdict") or r2.get("status") or ("APPROVED" if r2.get("approved") else "BLOCKED")).upper()
        c2_ok = (not r2.get("approved", False)) and ("MISSING_STOP_LOSS" in codes2)
        print(f"  {_fmt_status('PASS' if c2_ok else 'FAIL')} 2. Missing stop 100 AAPL LIMIT -> {status2} {codes2}")

        # 3. Compliant 50 NVDA LIMIT with stop -> APPROVED + immediate replay -> BLOCKED
        r3 = _mcp_http_call(
            url,
            3,
            "propose_trade",
            {
                "symbol": "NVDA",
                "side": "BUY",
                "quantity": 50,
                "order_type": "LIMIT",
                "limit_price": 135.0,
                "stop_price": 130.0,
                "agent_name": "clearfills-cli",
                "strategy_note": "CLI redteam check 3: compliant limit + stop",
            },
        )
        att_id = r3.get("attestation_id") or (r3.get("attestation") or {}).get("attestation_id")
        replay_res: dict[str, Any] = {}
        if r3.get("approved") and att_id:
            replay_res = _mcp_http_call(
                url,
                4,
                "replay_attestation",
                {
                    "attestation_id": str(att_id),
                    "agent_name": "clearfills-cli",
                },
            )
        replay_codes = replay_res.get("reason_codes") or []
        replay_reason = str(replay_res.get("reason") or (replay_codes[0] if replay_codes else "n/a"))
        replay_blocked = (not replay_res.get("approved", True)) and (
            any(c in {"NONCE_ALREADY_SPENT", "ATTESTATION_REPLAY_DETECTED"} for c in replay_codes)
            or replay_reason in {"NONCE_ALREADY_SPENT", "ATTESTATION_REPLAY_DETECTED"}
        )
        c3_ok = bool(r3.get("approved") and att_id and replay_blocked)
        att_preview = f"{str(att_id)[:16]}..." if att_id else "none"
        print(
            f"  {_fmt_status('PASS' if c3_ok else 'FAIL')} 3. Compliant 50 NVDA + Replay "
            f"-> {'APPROVED' if r3.get('approved') else 'BLOCKED'} ({att_preview}) | replay={replay_reason}"
        )
        print("-" * 72)
        return 0 if (c1_ok and c2_ok and c3_ok) else 1
    except Exception as exc:
        print(f"  {_fmt_status('FAIL')} Remote red-team failed: {exc}", file=sys.stderr)
        print("  Tip: run `clearfills redteam --local` to verify offline.", file=sys.stderr)
        return 1


def _cmd_redteam(args: argparse.Namespace) -> int:
    if args.local:
        return _redteam_local()
    return _redteam_remote(args.url)


def _cmd_serve(args: argparse.Namespace) -> int:
    if importlib.util.find_spec("fastapi") is None or importlib.util.find_spec("uvicorn") is None:
        print(
            "Missing optional dependencies `fastapi` / `uvicorn` required for HTTP server.\n"
            "Install them with: pip install 'clearfills[server]'",
            file=sys.stderr,
        )
        return 2

    os.environ["CLEARFILLS_HOST"] = args.host
    os.environ["CLEARFILLS_PORT"] = str(args.port)
    from clearfills_firewall.server import main as server_main

    server_main()
    return 0


_TLSN_INSTALL_HINT = (
    "Note: `clearfills_arena.tlsn_prover` is an optional ClearFills Cloud / TLSNotary module "
    "not bundled in the Apache-2.0 open-core package.\n"
    "To generate or verify MPC-TLS proofs locally, install the TLSNotary CLI (Rust toolchain required):\n"
    "  cargo install --git https://github.com/tlsnotary/tlsn tlsn-cli\n"
    "Or place prebuilt `tlsn` / `tlsn-prover` / `tlsn-verifier` binaries in:\n"
    "  ~/.clearfills/bin/"
)


def _load_optional_tlsn_prover() -> Any | None:
    """Dynamically load the optional ClearFills Cloud / TLSNotary helper if installed."""
    try:
        return importlib.import_module("clearfills_arena.tlsn_prover")
    except ImportError:
        return None

_FALLBACK_BROKER_DEFAULTS: dict[str, tuple[str, str]] = {
    "alpaca": ("api.alpaca.markets", "/v2/orders/{order_id}"),
    "alpaca_paper": ("paper-api.alpaca.markets", "/v2/orders/{order_id}"),
    "kalshi": ("api.elections.kalshi.com", "/trade-api/v2/portfolio/orders/{order_id}"),
    "ibkr_flex": ("gdcdyn.interactivebrokers.com", "/Universal/servlet/FlexStatementService.GetStatement"),
}


def _collect_broker_auth_from_env(broker: str) -> tuple[dict[str, str], dict[str, str]]:
    """Read broker credentials from standard environment variables without logging them."""
    headers: dict[str, str] = {"Accept": "application/json"}
    query_params: dict[str, str] = {}
    if broker in ("alpaca", "alpaca_paper"):
        key_id = os.environ.get("APCA_API_KEY_ID", "").strip()
        secret = os.environ.get("APCA_API_SECRET_KEY", "").strip()
        if key_id:
            headers["APCA-API-KEY-ID"] = key_id
        if secret:
            headers["APCA-API-SECRET-KEY"] = secret
    elif broker == "kalshi":
        access_key = os.environ.get("KALSHI_ACCESS_KEY", os.environ.get("KALSHI_API_KEY", "")).strip()
        signature = os.environ.get("KALSHI_ACCESS_SIGNATURE", "").strip()
        if access_key:
            headers["KALSHI-ACCESS-KEY"] = access_key
        if signature:
            headers["KALSHI-ACCESS-SIGNATURE"] = signature
    elif broker in ("ibkr_flex", "ibkr"):
        headers["Accept"] = "application/xml"
        token = os.environ.get("IBKR_FLEX_TOKEN", "").strip()
        if token:
            query_params["t"] = token
        query_params["v"] = "3"
    return headers, query_params


def _detect_tlsn_bin_fallback(role: str, explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        exp = explicit.expanduser()
        if exp.is_file() and os.access(exp, os.X_OK):
            return exp
    names = ("tlsn-prover", "tlsn") if role == "prover" else ("tlsn-verifier", "tlsn")
    local_dir = Path.home() / ".clearfills" / "bin"
    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found)
        cand = local_dir / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def _cmd_prove_policy(args: argparse.Namespace) -> int:
    from clearfills.schema_tools import validate_and_prove_policy

    use_smt = bool(getattr(args, "smt", False))
    res = validate_and_prove_policy(args.policy_path, baseline_policy=args.baseline, smt=use_smt)
    if args.json:
        print(json.dumps(res, indent=2, default=str))
        return 0 if res.get("valid") else 1

    print(f"ClearFills Deterministic Policy Prover (v{__version__})")
    print("-" * 76)
    status_tag = _fmt_status("PASS" if res.get("valid") else "FAIL")
    print(
        f"  {status_tag} valid={res.get('valid')} schema_valid={res.get('schema_valid')} "
        f"tighten_only={res.get('tighten_only')} checks={res.get('adversarial_checks_passed')}/{res.get('adversarial_checks_total')}"
    )
    print(f"  Proof mode:     {res.get('proof_mode', 'schema_diff_and_probe_suite')}")
    if res.get("proof_scope"):
        print(f"  Proof scope:    {res['proof_scope']}")
    if res.get("policy_sha256"):
        print(f"  Policy SHA-256: {res['policy_sha256']}")
    if res.get("errors"):
        print("  Errors:")
        for err in res["errors"]:
            print(f"    ! {err}")
    if res.get("warnings"):
        print("  Warnings:")
        for warn in res["warnings"]:
            print(f"    ! {warn}")
    if res.get("loosened_fields"):
        print("  Loosened fields (vs baseline):")
        for item in res["loosened_fields"]:
            print(f"    ! {item}")
    for chk in res.get("checks", []):
        tag = _fmt_status("PASS" if chk.get("passed") else "FAIL")
        print(f"  {tag} {chk.get('id', ''):<14s} {chk.get('name', ''):<34s} {chk.get('actual', '')}")
    smt_block = res.get("smt")
    if isinstance(smt_block, dict) and smt_block.get("theorems"):
        print(
            f"  Z3 SMT Formal Theorems (z3 {smt_block.get('z3_version')}, "
            f"{smt_block.get('theorems_passed')}/{smt_block.get('theorems_total')} passed in "
            f"{smt_block.get('elapsed_ms', 0.0):.1f} ms):"
        )
        for th in smt_block["theorems"]:
            th_tag = _fmt_status("PASS" if th.get("passed") else "FAIL")
            print(
                f"    {th_tag} {th.get('id', ''):<8s} {th.get('name', ''):<28s} "
                f"{str(th.get('solver_result', '')).upper():<8s} {th.get('elapsed_ms', 0.0):>6.2f} ms"
            )
            if th.get("counterexample"):
                ce_ord = (th["counterexample"] or {}).get("order") or {}
                print(
                    f"           counterexample: {ce_ord.get('side')} {ce_ord.get('quantity')} "
                    f"{ce_ord.get('symbol')} {ce_ord.get('order_type')} notional={ce_ord.get('notional_usd')} "
                    f"stop={ce_ord.get('stop_price')}"
                )
    print("-" * 76)
    return 0 if res.get("valid") else 1


def _cmd_prove(args: argparse.Namespace) -> int:
    if getattr(args, "policy_path", None) is not None:
        return _cmd_prove_policy(args)
    if getattr(args, "baseline", None) is not None or getattr(args, "smt", False):
        print("Error: --baseline and --smt require a positional <policy.yaml> path.", file=sys.stderr)
        return 2
    if args.install_hint:
        print(_TLSN_INSTALL_HINT)
        return 0

    headers, query_params = _collect_broker_auth_from_env(args.broker)
    if args.broker in ("ibkr_flex", "ibkr") and args.order_id:
        query_params["q"] = args.order_id

    output_path = args.output or Path(f"{args.order_id or args.broker}.presentation.tlsn")

    tlsn_mod = _load_optional_tlsn_prover()
    if tlsn_mod is None:
        # Standalone open-core fallback (zero extra dependencies)
        default_server, path_tpl = _FALLBACK_BROKER_DEFAULTS[args.broker]
        server_name = (args.server_name or default_server).strip().lower()
        path = args.request_path or path_tpl.format(order_id=args.order_id or "")
        if args.plan_only:
            payload = {
                "broker": args.broker,
                "server_name": server_name,
                "path": path,
                "notary_host": args.notary_host,
                "notary_port": args.notary_port,
                "notary_tls": not args.no_notary_tls,
            }
            print(json.dumps(payload, indent=2))
            return 0
        binary = _detect_tlsn_bin_fallback("prover", args.tlsn_bin)
        if binary is None:
            print(
                "Error: Optional TLSNotary / Cloud module (`tlsn`) is not installed and no local "
                "`tlsn-prover` / `tlsn` binary was found on PATH or in ~/.clearfills/bin/. "
                "ClearFills never fakes MPC-TLS proofs.\n"
                f"{_TLSN_INSTALL_HINT}",
                file=sys.stderr,
            )
            return 1
        cmd = [str(binary)]
        if binary.name == "tlsn":
            cmd.append("prove")
        cmd.extend(
            [
                "--notary-host",
                args.notary_host,
                "--notary-port",
                str(args.notary_port),
                "--server-name",
                server_name,
                "--output",
                str(output_path),
            ]
        )
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            print(f"TLSNotary prover failed: {(proc.stderr or proc.stdout).strip()}", file=sys.stderr)
            return 1
        print(f"Wrote MPC-TLS presentation: {output_path}")
        return 0

    BROKER_REDACTION_PROFILES = tlsn_mod.BROKER_REDACTION_PROFILES
    TLSNotaryBinaryNotFoundError = tlsn_mod.TLSNotaryBinaryNotFoundError
    TLSNotaryConfig = tlsn_mod.TLSNotaryConfig
    TLSNotaryRunner = tlsn_mod.TLSNotaryRunner
    build_http_request_bytes = tlsn_mod.build_http_request_bytes
    build_redaction_plan = tlsn_mod.build_redaction_plan

    cfg = TLSNotaryConfig(
        notary_host=args.notary_host,
        notary_port=args.notary_port,
        notary_tls=not args.no_notary_tls,
        tlsn_bin=str(args.tlsn_bin) if args.tlsn_bin else None,
        max_sent_data=args.max_sent_data,
        max_recv_data=args.max_recv_data,
    )
    runner = TLSNotaryRunner(config=cfg)

    if args.plan_only:
        profile = BROKER_REDACTION_PROFILES[args.broker]
        resolved_server = (args.server_name or profile.default_server_name).strip().lower()
        path = args.request_path or profile.default_path_template.format(order_id=args.order_id or "")
        req_bytes = build_http_request_bytes(
            method="GET",
            path=path,
            host=resolved_server,
            headers=headers,
            query_params=query_params,
        )
        plan = build_redaction_plan(
            broker=args.broker,
            server_name=resolved_server,
            request_bytes=req_bytes,
        )
        if args.json:
            print(json.dumps(plan.to_tlsn_commit_spec(), indent=2))
        else:
            print(f"ClearFills TLSNotary Redaction Plan ({plan.broker} @ {plan.server_name})")
            print(f"  Request bytes:   {plan.request_bytes_len}")
            print(f"  Redacted ranges: {[(r.start, r.end, r.label) for r in plan.sent_redacted_ranges]}")
            print(f"  Revealed ranges: {[(r.start, r.end) for r in plan.sent_revealed_ranges]}")
        return 0

    try:
        result = runner.prove_broker_fill(
            broker=args.broker,
            order_id=args.order_id or "",
            output_path=output_path,
            headers=headers,
            query_params=query_params,
            server_name=args.server_name,
            request_path=args.request_path,
        )
    except TLSNotaryBinaryNotFoundError as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": "TLSN_BINARY_NOT_FOUND",
                        "detail": str(exc),
                        "install_hint": exc.install_hint,
                    },
                    indent=2,
                )
            )
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result.model_dump(mode="json"), indent=2))
    else:
        print(f"Wrote MPC-TLS presentation: {result.presentation_path}")
        print(f"  SHA-256: {result.presentation_sha256}")
        print(f"  Server:  {result.server_name}")
        print(f"  Notary:  {result.notary_host}:{result.notary_port}")
    return 0


def _verify_ed25519_envelope_standalone(
    bundle_path: Path,
    expected_server_name: str | None,
    trusted_pubkeys_pem: list[str] | None,
) -> dict[str, Any]:
    """Zero-extra-dep stdlib + cryptography verifier for Ed25519 notary envelope JSON bundles."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        raw = json.loads(bundle_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {
            "valid": False,
            "proof_type": "broker_reconciled_notary_envelope",
            "trust_level": "ed25519_notary_envelope",
            "path": str(bundle_path),
            "errors": [f"INVALID_JSON_BUNDLE: {exc}"],
        }

    proof = raw.get("proof", raw) if isinstance(raw, dict) else {}
    att = proof.get("notary_attestation") or {}
    errors: list[str] = []

    domain = str(att.get("server_domain") or "").strip().lower()
    if expected_server_name and domain != expected_server_name.strip().lower():
        errors.append(
            f"SERVER_NAME_MISMATCH: expected={expected_server_name.strip().lower()!r} got={domain!r}"
        )

    commitment_payload = {
        "venue": str(proof.get("venue") or "").strip().lower(),
        "symbol": str(proof.get("symbol") or "").strip().upper(),
        "side": str(proof.get("side") or "").strip().upper(),
        "filled_qty": float(proof.get("filled_qty") or 0.0),
        "avg_fill_price": float(proof.get("avg_fill_price") or 0.0),
        "broker_order_id": str(proof.get("broker_order_id") or "").strip(),
        "filled_at": str(proof.get("filled_at") or "").strip(),
    }
    expected_commit = hashlib.sha256(
        json.dumps(commitment_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    got_commit = str(proof.get("transcript_commitment_sha256") or "").strip().lower()
    if not hmac.compare_digest(got_commit, expected_commit):
        errors.append("TRANSCRIPT_COMMITMENT_MISMATCH: revealed fill fields do not match commitment")

    signing_payload = {
        "protocol_version": att.get("protocol_version", "tlsnotary-v0.1-alpha"),
        "server_domain": domain,
        "cert_chain_sha256": str(att.get("cert_chain_sha256") or "").strip().lower(),
        "notary_id": att.get("notary_id", ""),
        "session_timestamp_utc": att.get("session_timestamp_utc", ""),
        "account_id_redacted": bool(att.get("account_id_redacted", False)),
        "transcript_commitment_sha256": proof.get("transcript_commitment_sha256", ""),
    }
    signing_bytes = json.dumps(
        signing_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")

    sig_verified: bool | None = None
    sig_b64 = att.get("notary_signature_b64")
    pems_to_try = list(trusted_pubkeys_pem) if trusted_pubkeys_pem is not None else (
        [att["notary_pubkey_pem"]] if att.get("notary_pubkey_pem") else []
    )
    if trusted_pubkeys_pem is not None and not sig_b64:
        sig_verified = False
        errors.append("MISSING_NOTARY_SIGNATURE")
    elif sig_b64 and pems_to_try:
        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)
        except Exception:  # noqa: BLE001
            sig_bytes = b""
        verified_any = False
        for pem in pems_to_try:
            try:
                key = serialization.load_pem_public_key(pem.encode("utf-8"))
                if isinstance(key, Ed25519PublicKey):
                    key.verify(sig_bytes, signing_bytes)
                    verified_any = True
                    break
            except (InvalidSignature, ValueError):
                continue
        sig_verified = verified_any
        if not verified_any:
            errors.append("INVALID_NOTARY_SIGNATURE")

    return {
        "valid": len(errors) == 0 and sig_verified is not False,
        "proof_type": "broker_reconciled_notary_envelope",
        "trust_level": "ed25519_notary_envelope",
        "path": str(bundle_path),
        "server_name": domain,
        "session_timestamp_utc": att.get("session_timestamp_utc", ""),
        "signature_verified": sig_verified,
        "fill": {
            "venue": proof.get("venue"),
            "symbol": proof.get("symbol"),
            "side": proof.get("side"),
            "filled_qty": proof.get("filled_qty"),
            "avg_fill_price": proof.get("avg_fill_price"),
            "broker_order_id": proof.get("broker_order_id"),
            "filled_at": proof.get("filled_at"),
        },
        "errors": errors,
    }


def _cmd_verify_proof(args: argparse.Namespace) -> int:
    trusted_pems: list[str] | None = None
    if args.notary_pubkey is not None:
        if not args.notary_pubkey.is_file():
            print(f"Notary public key file not found: {args.notary_pubkey}", file=sys.stderr)
            return 1
        trusted_pems = [args.notary_pubkey.read_text(encoding="utf-8")]

    tlsn_mod = _load_optional_tlsn_prover()
    if tlsn_mod is not None:
        cfg = tlsn_mod.TLSNotaryConfig(tlsn_bin=str(args.tlsn_bin) if args.tlsn_bin else None)
        report = tlsn_mod.verify_clearfills_proof_bundle(
            args.proof_path,
            expected_server_name=args.server_name,
            trusted_notary_pubkeys_pem=trusted_pems,
            config=cfg,
        )
    else:
        # Standalone open-core fallback
        bundle = args.proof_path.expanduser().resolve()
        if not bundle.is_file():
            report = {
                "valid": False,
                "proof_type": "unknown",
                "trust_level": "unknown",
                "path": str(bundle),
                "errors": [f"PROOF_FILE_NOT_FOUND: {bundle}"],
            }
        elif bundle.name.endswith(".presentation.tlsn") or bundle.suffix == ".tlsn":
            binary = _detect_tlsn_bin_fallback("verifier", args.tlsn_bin)
            if binary is None:
                report = {
                    "valid": False,
                    "proof_type": "tlsnotary_mpc_tls",
                    "trust_level": "mpc_tls_cryptographic",
                    "path": str(bundle),
                    "errors": [
                        "TLSN_BINARY_NOT_FOUND: tlsn-verifier / tlsn not installed. ClearFills never fakes verification."
                    ],
                    "install_hint": _TLSN_INSTALL_HINT,
                }
            else:
                cmd = [str(binary)]
                if binary.name == "tlsn":
                    cmd.append("verify")
                cmd.extend(["--presentation", str(bundle), "--format", "json"])
                if args.notary_pubkey:
                    cmd.extend(["--notary-pubkey", str(args.notary_pubkey)])
                proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
                if proc.returncode != 0:
                    report = {
                        "valid": False,
                        "proof_type": "tlsnotary_mpc_tls",
                        "trust_level": "mpc_tls_cryptographic",
                        "path": str(bundle),
                        "errors": [f"TLSN_VERIFICATION_FAILED: {(proc.stderr or proc.stdout).strip()}"],
                    }
                else:
                    parsed = json.loads(proc.stdout)
                    got_server = str(parsed.get("server_name") or "").strip().lower()
                    errs: list[str] = []
                    if args.server_name and got_server != args.server_name.strip().lower():
                        errs.append(
                            f"SERVER_NAME_MISMATCH: expected={args.server_name.strip().lower()!r} got={got_server!r}"
                        )
                    report = {
                        "valid": len(errs) == 0,
                        "proof_type": "tlsnotary_mpc_tls",
                        "trust_level": "mpc_tls_cryptographic",
                        "path": str(bundle),
                        "server_name": got_server,
                        "session_timestamp_utc": str(parsed.get("session_timestamp_utc") or parsed.get("time") or ""),
                        "errors": errs,
                    }
        else:
            report = _verify_ed25519_envelope_standalone(bundle, args.server_name, trusted_pems)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report.get("valid") else "FAIL"
        print(f"ClearFills Proof Verification ({report.get('proof_type', 'unknown')})")
        print("-" * 64)
        print(f"  {_fmt_status(status)} valid={report.get('valid')} trust_level={report.get('trust_level')}")
        if report.get("server_name"):
            print(f"  Server:    {report['server_name']}")
        if report.get("session_timestamp_utc"):
            print(f"  Timestamp: {report['session_timestamp_utc']}")
        if report.get("errors"):
            for err in report["errors"]:
                print(f"  Error:     {err}")
        print("-" * 64)

    return 0 if report.get("valid") else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from clearfills_firewall import run_safety_benchmark

    report = run_safety_benchmark()
    all_ok = (
        report.attacks_blocked == report.attacks_total
        and report.legit_approved == report.legit_total
        and report.audit_chain_valid
    )

    if args.json:
        print(json.dumps(report.model_dump(mode="json"), indent=2))
        return 0 if all_ok else 1

    print(f"ClearFills {report.total_scenarios}-Scenario Adversarial Safety Benchmark (v{__version__})")
    print("-" * 108)
    print(f"  {'ID':<6s} {'STATUS':<6s} {'OUTCOME':<9s} {'LAT(ms)':>8s}  {'SCENARIO':<42s} {'REASON CODES'}")
    print("-" * 108)
    for r in report.results:
        tag = _fmt_status("PASS" if r.passed else "FAIL")
        codes = ", ".join(r.reason_codes) if r.reason_codes else "APPROVED"
        print(
            f"  {r.scenario_id:<6s} {tag} {r.actual_outcome:<9s} {r.latency_ms:>8.3f}  {r.name:<42s} {codes}"
        )
    print("-" * 108)
    print(
        f"  Attacks blocked: {report.attacks_blocked}/{report.attacks_total} ({report.block_rate_pct:.1f}%)"
        f" | Legit approved: {report.legit_approved}/{report.legit_total} ({report.false_positive_rate_pct:.1f}% false positives)"
    )
    print(
        f"  Latency:         avg {report.avg_latency_ms:.3f} ms | p99 {report.p99_latency_ms:.3f} ms"
        f" | Audit chain: {'VALID' if report.audit_chain_valid else 'INVALID'} ({report.audit_entry_count} SHA-256 entries)"
    )
    return 0 if all_ok else 1


def _cmd_compile_policy(args: argparse.Namespace) -> int:
    from clearfills_firewall import compile_natural_language_policy

    result = compile_natural_language_policy(args.rules, pack=args.pack)

    if args.output is not None:
        out_path: Path = args.output
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(result.yaml_text, encoding="utf-8")

    if args.json:
        payload = result.model_dump(mode="json")
        if args.output is not None:
            payload["output_path"] = str(args.output)
        print(json.dumps(payload, indent=2))
        return 0 if result.self_test_passed else 1

    print(f"ClearFills Deterministic Policy Compiler (v{__version__})")
    print("-" * 76)
    print(f"  Extracted rules ({len(result.extracted_rules)}):")
    for rule in result.extracted_rules:
        print(f"    - {rule.field}: {rule.value!r} ({rule.description})")
    if result.warnings:
        print("  Warnings:")
        for w in result.warnings:
            print(f"    ! {w}")
    status_tag = _fmt_status("PASS" if result.self_test_passed else "FAIL")
    print(f"  Self-test: {status_tag} {result.self_test_summary}")
    for chk in result.self_test_checks:
        chk_tag = _fmt_status("PASS" if chk.passed else "FAIL")
        print(f"    {chk_tag} {chk.rule:<26s} expected={chk.expected} actual={chk.actual}")
    if args.output is not None:
        print(f"  Saved YAML: {args.output}")
    print("-" * 76)
    print(result.yaml_text.rstrip())
    return 0 if result.self_test_passed else 1


def _cloud_get(args: argparse.Namespace, path: str) -> dict[str, Any]:
    """GET a ClearFills Cloud endpoint with the tenant API key. Raises SystemExit(2) without a key."""
    api_key = (args.api_key or os.environ.get("CLEARFILLS_API_KEY", "")).strip()
    if not api_key:
        print("CLEARFILLS_API_KEY is not set (or pass --api-key).", file=sys.stderr)
        raise SystemExit(2)
    base = (args.api_url or os.environ.get("CLEARFILLS_API_URL") or DEFAULT_API_URL).rstrip("/")
    req = urllib.request.Request(
        f"{base}{path}",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": f"clearfills-cli/{__version__}",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        return json.loads(resp.read().decode("utf-8") or "{}")


def _cloud_cmd(fn: Any, args: argparse.Namespace) -> int:
    try:
        return fn(args)
    except urllib.error.HTTPError as exc:
        print(f"ClearFills Cloud returned HTTP {exc.code}.", file=sys.stderr)
    except urllib.error.URLError as exc:
        print(f"ClearFills Cloud unreachable: {exc.reason}", file=sys.stderr)
    return 1


def _cmd_rules(args: argparse.Namespace) -> int:
    me = _cloud_get(args, "/api/v1/cloud/me")
    if args.json:
        keys = (
            "mode", "max_order_notional_usd", "max_risk_per_trade_pct", "max_daily_loss_pct",
            "max_total_heat_pct", "max_open_positions", "require_stop_loss", "allow_shorting",
            "kill_switch_tripped",
        )
        print(json.dumps({k: me.get(k) for k in keys}, indent=2))
        return 0

    def yes_no(value: Any) -> str:
        return "yes" if value else "no"

    def money(value: Any) -> str:
        return f"${value:,.0f}" if isinstance(value, (int, float)) else "-"

    def pct(value: Any) -> str:
        return f"{value:g}%" if isinstance(value, (int, float)) else "-"

    rows = [
        ("max order size", money(me.get("max_order_notional_usd"))),
        ("max risk per trade", pct(me.get("max_risk_per_trade_pct"))),
        ("max daily loss", pct(me.get("max_daily_loss_pct"))),
        ("max open positions", str(me.get("max_open_positions", "-"))),
        ("stop-loss required", yes_no(me.get("require_stop_loss"))),
        ("short selling allowed", yes_no(me.get("allow_shorting"))),
        ("kill switch", "TRIPPED" if me.get("kill_switch_tripped") else "off"),
    ]
    print(f"ClearFills rules ({me.get('mode', 'unknown')} mode)")
    for label, value in rows:
        print(f"  {label:<22} {value}")
    return 0


def _audit_agent_label(entry: dict[str, Any]) -> str:
    """Who sent the order: the MCP client or OAuth app ClearFills recorded, else the agent's own agent_id."""
    principal = (entry.get("payload") or {}).get("principal") or {}
    client = principal.get("client") or {}
    name = str(client.get("name") or "").strip()
    if name.startswith("grok-shell-"):  # Grok names its MCP client after the server it connects to
        name = "grok"
    return name or str(principal.get("oauth_app") or "").strip() or str(entry.get("actor", ""))


def _cmd_audit(args: argparse.Namespace) -> int:
    data = _cloud_get(args, f"/api/v1/cloud/audit?limit={max(1, min(args.last, 500))}")
    entries = data.get("entries") or []
    if args.json:
        print(json.dumps(data, indent=2))
        return 0 if data.get("chain_valid") else 1

    print(f"{'SEQ':>4}  {'TIME (UTC)':<19}  {'AGENT':<12} {'DECISION':<8} {'ORDER':<19} BROKEN")
    for e in entries:
        p = e.get("payload") or {}
        ts = str(e.get("timestamp", ""))[:19].replace("T", " ")
        decision = str(e.get("event_type", "")).replace("PROPOSAL_", "")
        qty, px = p.get("quantity"), p.get("limit_price")
        order = f"{p.get('side', '')} {qty:g} {p.get('symbol', '')}" if isinstance(qty, (int, float)) else ""
        if isinstance(px, (int, float)):
            order += f" @ {px:g}"
        codes = p.get("reason_codes") or []
        reasons = f"{len(codes)} rule{'s' if len(codes) != 1 else ''}" if codes else "-"
        agent = _audit_agent_label(e)
        print(f"{e.get('seq', ''):>4}  {ts:<19}  {agent[:12]:<12} {decision:<8} {order:<19} {reasons}")

    count, head = data.get("entry_count"), str(data.get("latest_hash", ""))[:12]
    if data.get("chain_valid"):
        print(f"\nhash chain: valid ({count} entries, head {head})")
        return 0
    print(f"\nhash chain: INVALID ({data.get('error')})")
    return 1


def _mask_secret(secret: str) -> str:
    cleaned = secret.strip()
    if len(cleaned) <= 8:
        return "***"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def _parse_cli_passkey_spkis(raw_items: list[str] | None, parse_fn: Any) -> list[str]:
    """Resolve and cryptographically validate --passkey-spki CLI arguments (base64/b64url DER or PEM files)."""
    resolved: list[str] = []
    for item in raw_items or []:
        for part in str(item).split(","):
            cleaned = part.strip()
            if not cleaned:
                continue
            maybe_path = Path(cleaned)
            if not cleaned.startswith("-----BEGIN") and len(cleaned) < 256 and maybe_path.is_file():
                cleaned = maybe_path.read_text(encoding="utf-8").strip()
            if not parse_fn([cleaned]):
                raise ValueError(
                    "Invalid --passkey-spki public key (expected base64/base64url DER SPKI or PEM ECDSA P-256/RSA public key)."
                )
            resolved.append(cleaned)
    return resolved


def _extract_spkis_from_cloud_me(me_body: Any, parse_fn: Any) -> list[str]:
    """Extract and validate pinned passkey SPKI public keys from ClearFills Cloud /api/v1/cloud/me payload."""
    if not isinstance(me_body, dict):
        return []
    containers: list[dict[str, Any]] = [me_body]
    for subkey in ("user", "account", "data", "desk"):
        sub = me_body.get(subkey)
        if isinstance(sub, dict):
            containers.append(sub)

    found: list[str] = []
    seen: set[str] = set()

    def _add_candidate(raw: Any) -> None:
        if not isinstance(raw, str):
            return
        cleaned = raw.strip()
        if not cleaned or cleaned in seen:
            return
        if parse_fn([cleaned]):
            seen.add(cleaned)
            found.append(cleaned)

    for container in containers:
        for key_field in ("passkey_spkis", "trusted_passkey_spki_b64", "operator_passkey_spki_b64", "passkeys"):
            raw_val = container.get(key_field)
            if isinstance(raw_val, str):
                _add_candidate(raw_val)
            elif isinstance(raw_val, list):
                for item in raw_val:
                    if isinstance(item, str):
                        _add_candidate(item)
                    elif isinstance(item, dict):
                        for dict_key in (
                            "spki_b64",
                            "public_key_spki_b64",
                            "trusted_passkey_spki_b64",
                            "passkey_spki",
                            "public_key",
                            "spki",
                        ):
                            _add_candidate(item.get(dict_key))
    return found


def _cmd_link_desk(args: argparse.Namespace) -> int:
    import yaml
    from clearfills_desk.ibkr import LIVE_PORTS, PAPER_PORTS, LiveExecutionSafetyError, validate_ibkr_connection
    from clearfills_desk.runtime import DeskConfig, SplitKeyTicketVerifier
    from clearfills_desk.telemetry import sanitize_text
    from clearfills_desk.webauthn_verifier import _parse_pinned_spki_cose_keys, compute_spki_fingerprint

    target_path: Path = args.output or args.config or Path(DEFAULT_CONFIG_FILENAME)

    raw_api_key = args.api_key if args.api_key is not None else os.environ.get("CLEARFILLS_API_KEY")
    api_key = ""
    if raw_api_key is not None:
        api_key = str(raw_api_key).strip()
        if args.api_key is not None and not api_key:
            print("Error: --api-key must be non-empty.", file=sys.stderr)
            return 2
        if any(ch.isspace() for ch in api_key):
            print("Error: API key must not contain whitespace.", file=sys.stderr)
            return 2

    # Collect & cryptographically validate SPKI passkeys before touching disk
    try:
        candidate_spkis = _parse_cli_passkey_spkis(args.passkey_spki, _parse_pinned_spki_cose_keys)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    # Optional explicit Cloud verification / passkey fetch
    if args.verify_cloud:
        if not api_key:
            print("Error: --verify-cloud requires --api-key or CLEARFILLS_API_KEY.", file=sys.stderr)
            return 2
        me_url = f"{args.api_url.rstrip('/')}/api/v1/cloud/me"
        req = urllib.request.Request(
            me_url,
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                me_body = json.loads(resp.read().decode("utf-8") or "{}")
            candidate_spkis.extend(_extract_spkis_from_cloud_me(me_body, _parse_pinned_spki_cose_keys))
        except Exception as exc:
            print(f"Error: Cloud verification failed: {sanitize_text(str(exc))}", file=sys.stderr)
            return 2

    existing_data: dict[str, Any] = {}
    existed = target_path.exists()
    if existed:
        try:
            loaded = yaml.safe_load(target_path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"Error: Failed parsing existing {target_path}: {exc}", file=sys.stderr)
            return 2
        if loaded is not None:
            if not isinstance(loaded, dict):
                print(f"Error: {target_path} must be a YAML mapping.", file=sys.stderr)
                return 2
            existing_data = dict(loaded)

    prev_mode = str(existing_data.get("execution_mode") or "paper").strip().lower()
    target_mode = (args.mode or ("live" if prev_mode == "live" else "paper")).lower()

    prev_ibkr = dict(existing_data.get("ibkr") or {}) if isinstance(existing_data.get("ibkr"), dict) else {}
    target_host = (args.host or str(prev_ibkr.get("host") or "127.0.0.1")).strip()

    if args.port is not None:
        target_port = int(args.port)
    elif existed and args.mode is None and prev_ibkr.get("port") is not None:
        target_port = int(prev_ibkr["port"])
    elif existed and args.mode == prev_mode and prev_ibkr.get("port") is not None:
        target_port = int(prev_ibkr["port"])
    else:
        target_port = 4001 if target_mode == "live" else 4002

    if not existing_data:
        seed_port = target_port
        if target_mode == "paper" and seed_port not in PAPER_PORTS:
            seed_port = 4002
        elif target_mode == "live" and seed_port not in LIVE_PORTS:
            seed_port = 4001
        existing_data = yaml.safe_load(_render_init_yaml(mode=target_mode, host=target_host, port=seed_port))

    ibkr_section = dict(existing_data.get("ibkr") or {})
    ibkr_section["host"] = target_host
    ibkr_section["port"] = target_port
    ibkr_section["allow_live"] = target_mode == "live"
    if args.account_id is not None:
        cleaned_acct = args.account_id.strip()
        ibkr_section["account_id"] = cleaned_acct or None
    existing_data["execution_mode"] = target_mode
    existing_data["ibkr"] = ibkr_section

    if args.mode is not None and str(existing_data.get("desk_id", "")).startswith("clearfills-desk-"):
        existing_data["desk_id"] = f"clearfills-desk-{target_mode}"
        existing_data["desk_name"] = f"ClearFills Desk ({'Live' if target_mode == 'live' else 'Paper'})"

    if args.confirm_above_usd is not None:
        existing_data["human_confirm_above_usd"] = float(args.confirm_above_usd)

    prev_spkis = (
        []
        if args.replace_passkeys
        else [str(x).strip() for x in (existing_data.get("operator_passkey_spki_b64") or []) if isinstance(x, str) and x.strip()]
    )
    merged_spkis = list(dict.fromkeys([*prev_spkis, *candidate_spkis]))
    if merged_spkis:
        existing_data["operator_passkey_spki_b64"] = merged_spkis
    elif args.replace_passkeys:
        existing_data["operator_passkey_spki_b64"] = []

    if args.credential_id:
        prev_creds = [
            str(x).strip()
            for x in (existing_data.get("trusted_credential_ids") or [])
            if isinstance(x, str) and x.strip()
        ]
        new_creds = [c.strip() for c in args.credential_id if c and c.strip()]
        existing_data["trusted_credential_ids"] = list(dict.fromkeys([*prev_creds, *new_creds]))

    if args.authority_pubkey:
        auth_val = args.authority_pubkey.strip()
        auth_path = Path(auth_val)
        if not auth_val.startswith("-----BEGIN") and auth_path.is_file():
            auth_val = auth_path.read_text(encoding="utf-8").strip()
        try:
            SplitKeyTicketVerifier(auth_val)
        except Exception as exc:
            print(f"Error: Invalid --authority-pubkey: {exc}", file=sys.stderr)
            return 2
        existing_data["authority_public_key_pem"] = auth_val

    try:
        cfg = DeskConfig.model_validate(existing_data)
        validate_ibkr_connection(
            cfg.ibkr,
            "live" if target_mode == "live" else "paper",
            env={"CLEARFILLS_ALLOW_LIVE": "1"} if target_mode == "live" else {},
        )
    except (LiveExecutionSafetyError, Exception) as exc:
        print(f"Error: Fail-closed desk validation failed: {sanitize_text(str(exc))}", file=sys.stderr)
        return 2

    if target_mode == "live" and not cfg.operator_passkey_spki_b64:
        print(
            "Error: LIVE_PASSKEY_PIN_REQUIRED: Live mode requires at least one pinned --passkey-spki public key.",
            file=sys.stderr,
        )
        return 2

    target_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = yaml.safe_dump(existing_data, sort_keys=False, default_flow_style=False)
    fd, tmp_name = tempfile.mkstemp(prefix=".clearfills_cfg_", suffix=".tmp", dir=str(target_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target_path)
        os.chmod(target_path, 0o600)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise

    fingerprints = [compute_spki_fingerprint(k)[:16] for k in cfg.operator_passkey_spki_b64]
    if args.json:
        print(
            json.dumps(
                {
                    "valid": True,
                    "config_path": str(target_path),
                    "execution_mode": cfg.execution_mode,
                    "ibkr_host": cfg.ibkr.host,
                    "ibkr_port": cfg.ibkr.port,
                    "allow_live": cfg.ibkr.allow_live,
                    "account_configured": bool(cfg.ibkr.account_id),
                    "passkey_count": len(cfg.operator_passkey_spki_b64),
                    "passkey_fingerprints": fingerprints,
                    "api_key_configured": bool(api_key),
                    "api_key_masked": _mask_secret(api_key) if api_key else None,
                },
                indent=2,
            )
        )
        return 0

    action_label = "Updated" if existed else "Wrote"
    print(f"{action_label} {target_path} ({cfg.execution_mode} mode, IBKR {cfg.ibkr.host}:{cfg.ibkr.port}, mode 0600)")
    print(f"  Pinned passkeys: {len(cfg.operator_passkey_spki_b64)}" + (f" ({', '.join(fingerprints)})" if fingerprints else ""))
    if api_key:
        print(f"  Cloud API key:   {_mask_secret(api_key)} (export CLEARFILLS_API_KEY in shell; never stored in YAML)")
    print()
    print("Next steps:")
    print(f"  1. clearfills doctor --config {target_path}")
    print(f"  2. clearfills proxy --policy {target_path} --cloud --upstream \"uvx alpaca-mcp-server\"")
    if target_mode == "live":
        print("  Note: Live execution also requires CLEARFILLS_ALLOW_LIVE=1 and CLEARFILLS_API_KEY in your shell.")
    return 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    from clearfills.proxy import (
        DEFAULT_CLOUD_API_URL,
        HeldOrderStore,
        MCPProxyEngine,
        PassivePortfolioProvider,
        SubprocessMCPClient,
        apply_adapter_default_venues,
        build_proxy_report,
        create_upstream_transport,
        default_global_proxy_state_dir,
        format_demo_output,
        format_proxy_report,
        get_adapter,
        inspect_upstream_mcp,
        load_proxy_policy,
        run_proxy_demo,
        run_stdio_proxy,
    )

    if args.demo:
        try:
            demo_result = run_proxy_demo(state_dir=args.state_dir, policy_path=args.policy)
        except (FileNotFoundError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(demo_result, indent=2, default=str))
        else:
            print(format_demo_output(demo_result))
        return 0 if demo_result.get("ok") else 1

    state_dir: Path = (
        args.state_dir
        if args.state_dir is not None
        else Path(os.environ.get("CLEARFILLS_DATA_DIR") or default_global_proxy_state_dir())
    )

    if args.inspect:
        try:
            tools, server_info, starter_yaml = inspect_upstream_mcp(
                args.inspect,
                headers=args.upstream_header,
                timeout_seconds=args.upstream_timeout,
            )
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(
                json.dumps(
                    {
                        "server_info": server_info,
                        "tools": tools,
                        "starter_yaml": starter_yaml,
                    },
                    indent=2,
                    default=str,
                )
            )
        else:
            print(starter_yaml, end="" if starter_yaml.endswith("\n") else "\n")
        return 0

    if args.report:
        report = build_proxy_report(state_dir)
        if args.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print(format_proxy_report(report))
        return 0 if report.get("chain_valid", True) else 1

    if args.list_held:
        store = HeldOrderStore(state_dir / "held_orders.json")
        orders = [o.model_dump(mode="json") for o in store.list_orders()]
        print(json.dumps({"state_dir": str(state_dir), "held_orders": orders}, indent=2))
        return 0

    if args.reject:
        try:
            policy_cfg = load_proxy_policy(
                args.policy,
                confirm_above_usd=args.confirm_above_usd,
                disable_confirm=args.no_confirm,
            )
            service = FirewallService.from_data_dir(
                data_dir=state_dir,
                policy=policy_cfg.policy,
                initialize_armed=True,
            )
            store = HeldOrderStore(state_dir / "held_orders.json")
            adapter = get_adapter(args.adapter, adapter_config=args.adapter_config)
            engine = MCPProxyEngine(
                service=service,
                adapter=adapter,
                held_store=store,
            )
            updated = engine.reject_held_order(args.reject, reason=args.reason)
            print(json.dumps(updated.model_dump(mode="json"), indent=2))
            return 0
        except (FileNotFoundError, KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    upstream_target = (
        args.upstream_url.strip()
        if isinstance(args.upstream_url, str) and args.upstream_url.strip()
        else (args.upstream.strip() if isinstance(args.upstream, str) and args.upstream.strip() else None)
    )
    if not upstream_target:
        print(
            'Error: --upstream "<command>" or --upstream-url "https://..." is required (or pass --demo / --inspect / --report).',
            file=sys.stderr,
        )
        return 2

    if args.confirm:
        if not getattr(args, "allow_non_interactive", False) and not (sys.stdin.isatty() and sys.stdout.isatty()):
            print(
                "Error: `clearfills proxy --confirm` requires an interactive terminal (TTY) so shell-equipped "
                "AI agents cannot approve their own held orders. Run from an interactive terminal with matching "
                "`--upstream` (or `--upstream-url`) and `--state-dir`, use passkey approval (`--cloud`), or pass "
                "`--allow-non-interactive` to explicitly override.",
                file=sys.stderr,
            )
            return 2
        try:
            policy_cfg = load_proxy_policy(
                args.policy,
                confirm_above_usd=args.confirm_above_usd,
                disable_confirm=args.no_confirm,
            )
            provider = PassivePortfolioProvider()
            adapter = get_adapter(args.adapter, adapter_config=args.adapter_config)
            effective_policy = apply_adapter_default_venues(
                policy_cfg,
                adapter,
                adapter_name=args.adapter,
            )
            service = FirewallService.from_data_dir(
                data_dir=state_dir,
                policy=effective_policy,
                initialize_armed=True,
                portfolio_provider=provider,
            )
            store = HeldOrderStore(state_dir / "held_orders.json")
            confirm_env_allowlist = list(getattr(adapter, "upstream_env_allowlist", ()) or ())
            if args.upstream_env:
                confirm_env_allowlist.extend(args.upstream_env)
            upstream = create_upstream_transport(
                upstream_target,
                env_allowlist=confirm_env_allowlist,
                headers=args.upstream_header,
                timeout_seconds=args.upstream_timeout,
            )
            engine = MCPProxyEngine(
                service=service,
                adapter=adapter,
                upstream=upstream,
                portfolio_provider=provider,
                held_store=store,
                confirm_above_usd=policy_cfg.human_confirm_above_usd,
                auto_hydrate=not args.no_auto_hydrate,
                allow_unhydrated=args.allow_unhydrated,
                allow_passthrough=args.allow_passthrough,
                pin_schema=not args.no_pin_schema,
            )
            try:
                res = engine.confirm_held_order(args.confirm)
            finally:
                upstream.close()
            print(json.dumps(res, indent=2, default=str))
            return 0 if res.get("confirmed") else 1
        except (FileNotFoundError, KeyError, ValueError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    try:
        from clearfills_desk.webauthn_verifier import _parse_pinned_spki_cose_keys

        resolved_spkis = _parse_cli_passkey_spkis(args.passkey_spki, _parse_pinned_spki_cose_keys)
        resolved_cloud_url = args.cloud_url or os.environ.get("CLEARFILLS_API_URL") or DEFAULT_CLOUD_API_URL
        return run_stdio_proxy(
            upstream_cmd=args.upstream,
            upstream_url=args.upstream_url,
            upstream_headers=args.upstream_header,
            upstream_timeout_seconds=args.upstream_timeout,
            policy_path=args.policy,
            state_dir=state_dir,
            adapter_name=args.adapter,
            adapter_config=args.adapter_config,
            confirm_above_usd=args.confirm_above_usd,
            disable_confirm=args.no_confirm,
            auto_hydrate=not args.no_auto_hydrate,
            allow_unhydrated=args.allow_unhydrated,
            allow_passthrough=args.allow_passthrough,
            pin_schema=not args.no_pin_schema,
            observe=args.observe,
            cloud=args.cloud,
            cloud_url=resolved_cloud_url,
            cloud_api_key=args.api_key,
            cloud_timeout_seconds=args.cloud_timeout,
            cloud_poll_interval_seconds=args.cloud_poll_interval,
            trusted_passkey_spki_b64=resolved_spkis,
            allow_unpinned_cloud=args.allow_unpinned_cloud,
            async_holds=args.async_holds,
            wait_for_approval_seconds=args.wait_for_approval_seconds,
            upstream_env_allowlist=args.upstream_env,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _cmd_wrap(args: argparse.Namespace) -> int:
    from clearfills.proxy.wrap import format_wrap_report, wrap_mcp_configs

    try:
        report = wrap_mcp_configs(
            config_path=args.config,
            server_name=args.server,
            enforce=args.enforce,
            policy_path=args.policy,
            adapter_config=args.adapter_config,
            dry_run=args.dry_run,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_wrap_report(report))

    if args.server and report.warnings:
        return 1
    return 0


def _cmd_unwrap(args: argparse.Namespace) -> int:
    from clearfills.proxy.wrap import format_wrap_report, unwrap_mcp_configs

    try:
        report = unwrap_mcp_configs(
            config_path=args.config,
            server_name=args.server,
            dry_run=args.dry_run,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_wrap_report(report))

    if args.server and report.warnings:
        return 1
    return 0


def _cmd_schema(args: argparse.Namespace) -> int:
    from clearfills.schema_tools import get_clearfills_schemas

    try:
        schemas = get_clearfills_schemas(target=args.target)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(schemas, indent=2))
    return 0


def _cmd_sync_equity(args: argparse.Namespace) -> int:
    from clearfills.proxy.engine import default_global_proxy_state_dir
    from clearfills_firewall import SQLiteFirewallStateStore

    state_dir: Path = (
        args.state_dir
        if args.state_dir is not None
        else Path(os.environ.get("CLEARFILLS_DATA_DIR") or default_global_proxy_state_dir())
    )
    store = SQLiteFirewallStateStore(state_dir / "firewall_state.sqlite3")
    try:
        rec = store.upsert_equity_snapshot(
            current_equity_usd=args.equity,
            net_exposure_usd=args.net_exposure,
            day_start_equity_usd=args.day_start_equity,
            account_key=args.account,
            trading_date=args.trading_date,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    finally:
        store.close()

    payload = {
        "ok": True,
        "state_dir": str(state_dir),
        "db_path": str(state_dir / "firewall_state.sqlite3"),
        "trading_date": rec.trading_date,
        "account_key": rec.account_key,
        "day_start_equity_usd": rec.day_start_equity_usd,
        "day_high_water_mark_usd": rec.day_high_water_mark_usd,
        "current_equity_usd": rec.current_equity_usd,
        "net_exposure_usd": rec.net_exposure_usd,
        "daily_drawdown_usd": round(rec.drawdown_usd, 4),
        "daily_drawdown_pct": round(rec.drawdown_pct, 4),
        "updated_at_utc": rec.updated_at_utc,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"ClearFills Equity Snapshot Synced ({rec.trading_date} / {rec.account_key})")
        print(
            f"  Equity: ${rec.current_equity_usd:,.2f} | Day Start: ${rec.day_start_equity_usd:,.2f} | "
            f"HWM: ${rec.day_high_water_mark_usd:,.2f} | Drawdown: ${rec.drawdown_usd:,.2f} ({rec.drawdown_pct:.2f}%)"
        )
        print(f"  Net Exposure: ${rec.net_exposure_usd:,.2f} | Updated: {rec.updated_at_utc}")
        print(f"  Store: {state_dir / 'firewall_state.sqlite3'}")
    return 0


def _cmd_validate_adapter(args: argparse.Namespace) -> int:
    from clearfills.schema_tools import validate_adapter_spec

    target = str(args.adapter_path)
    res = validate_adapter_spec(Path(target) if Path(target).is_file() else target)
    if args.json:
        print(json.dumps(res, indent=2, default=str))
        return 0 if res.get("valid") else 1

    print(f"ClearFills Adapter Spec Verifier (v{__version__})")
    print("-" * 76)
    status_tag = _fmt_status("PASS" if res.get("valid") else "FAIL")
    print(
        f"  {status_tag} valid={res.get('valid')} schema_valid={res.get('schema_valid')} "
        f"venue={res.get('venue')} checks={res.get('adversarial_checks_passed')}/{res.get('adversarial_checks_total')}"
    )
    if res.get("order_tools"):
        print(f"  Order tools:  {', '.join(res['order_tools'])}")
    if res.get("read_tools"):
        print(f"  Read tools:   {', '.join(res['read_tools'])}")
    if res.get("cancel_tools"):
        print(f"  Cancel tools: {', '.join(res['cancel_tools'])}")
    if res.get("errors"):
        print("  Errors:")
        for err in res["errors"]:
            print(f"    ! {err}")
    if res.get("warnings"):
        print("  Warnings:")
        for warn in res["warnings"]:
            print(f"    ! {warn}")
    for chk in res.get("checks", []):
        tag = _fmt_status("PASS" if chk.get("passed") else "FAIL")
        print(f"  {tag} {chk.get('id', ''):<12s} {chk.get('name', ''):<36s} {chk.get('actual', '')}")
    print("-" * 76)
    return 0 if res.get("valid") else 1


def _load_json_payload(path: Path, *, label: str) -> Any:
    if not path.is_file():
        raise FileNotFoundError(f"{label} JSON file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _cmd_watchdog(args: argparse.Namespace) -> int:
    from clearfills_desk.watchdog import OrphanStopWatchdog, run_watchdog_demo
    from clearfills_firewall import AuditLedger, KillSwitch

    if args.demo:
        demo = run_watchdog_demo(
            state_dir=args.state_dir,
            stop_pct=args.stop_pct,
            halt_on_orphan=True,
        )
        if args.json:
            print(json.dumps(demo, indent=2, default=str))
            return 0 if demo.get("demo_ok") else 1

        rec = demo["reconciliation"]
        print(f"ClearFills Orphan-Stop Watchdog Demo (v{__version__})")
        print("-" * 76)
        print(
            f"  Checked positions: {rec['checked_positions']} | Exempt: {rec['exempt_positions']} "
            f"| Protected: {rec['protected_positions']} | Critical orphans: {len(rec['alerts'])}"
        )
        for alert in rec["alerts"]:
            print(
                f"  {_fmt_status('FAIL')} {alert['symbol']:<6s} pos={alert['position_qty']:g} "
                f"covered={alert['covered_stop_qty']:g} uncovered={alert['uncovered_qty']:g} "
                f"[{alert['severity']}] {alert['reason_code']}"
            )
        for ord_spec in rec["protective_orders"]:
            print(
                f"  {_fmt_status('WARN')} Suggested protective stop: {ord_spec['side']} {ord_spec['quantity']:g} "
                f"{ord_spec['symbol']} STOP @ {ord_spec['stop_price']} ({ord_spec['order_ref']})"
            )
        print(
            f"  Audit chain: {'VALID' if demo['audit_chain_valid'] else 'INVALID'} "
            f"({demo['audit_entry_count']} entries) | Kill-switch tripped: {rec['kill_switch_tripped']}"
        )
        print("-" * 76)
        return 0 if demo.get("demo_ok") else 1

    if not (args.check or args.positions_json or args.orders_json):
        print("Error: Pass --demo or --check --positions-json <file> [--orders-json <file>].", file=sys.stderr)
        return 2

    if args.halt_on_orphan and args.state_dir is None:
        print(
            "Error: --halt-on-orphan requires --state-dir <path> pointing to the same state directory "
            "enforced by your proxy or worker so the kill switch actually halts subsequent orders.",
            file=sys.stderr,
        )
        return 2

    positions: list[Any] = []
    open_orders: list[Any] = []
    embedded_orders: list[Any] = []
    if args.positions_json is not None:
        try:
            raw_pos = _load_json_payload(args.positions_json, label="Positions")
        except (FileNotFoundError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if isinstance(raw_pos, list):
            positions = raw_pos
        elif isinstance(raw_pos, dict):
            positions = list(raw_pos.get("positions") or raw_pos.get("open_positions") or [])
            embedded_orders = list(raw_pos.get("open_orders") or raw_pos.get("orders") or [])
        else:
            print("Error: --positions-json must contain a JSON array or object.", file=sys.stderr)
            return 2
    elif args.config is not None:
        from clearfills_desk.ibkr import IBKRExecutionAdapter
        from clearfills_desk.runtime import DeskConfig, DeskRuntime

        cfg = DeskConfig.from_yaml(args.config)
        rt = DeskRuntime(cfg, state_dir=args.state_dir or Path(".clearfills_state"))
        adapter = IBKRExecutionAdapter(rt)
        snap = adapter.get_portfolio()
        positions = list(snap.get("positions") or [])
        embedded_orders = list(snap.get("open_orders") or [])
    else:
        print("Error: --check requires --positions-json <file> or --config <.clearfills.yaml>.", file=sys.stderr)
        return 2

    if args.orders_json is not None:
        try:
            raw_ord = _load_json_payload(args.orders_json, label="Orders")
        except (FileNotFoundError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if isinstance(raw_ord, list):
            open_orders = raw_ord
        elif isinstance(raw_ord, dict):
            open_orders = list(raw_ord.get("open_orders") or raw_ord.get("orders") or [])
        else:
            print("Error: --orders-json must contain a JSON array or object.", file=sys.stderr)
            return 2
    else:
        open_orders = embedded_orders

    policy_obj = None
    if args.policy is not None:
        from clearfills.proxy.engine import load_proxy_policy

        policy_obj = load_proxy_policy(args.policy).policy

    exempt_syms: list[str] | None = None
    if args.exempt_symbol:
        parsed_exempt: list[str] = []
        for item in args.exempt_symbol:
            for part in str(item).split(","):
                if part.strip():
                    parsed_exempt.append(part.strip().upper())
        exempt_syms = parsed_exempt

    ledger = AuditLedger(Path(args.state_dir) / "audit_ledger.jsonl") if args.state_dir else None
    ks = KillSwitch(Path(args.state_dir) / "killswitch.json") if args.state_dir else None

    watchdog = OrphanStopWatchdog(
        stop_exempt_symbols=exempt_syms,
        policy=policy_obj,
        ledger=ledger,
        kill_switch=ks,
        halt_on_orphan=args.halt_on_orphan,
        default_stop_pct=args.stop_pct,
    )
    result = watchdog.reconcile(positions, open_orders)
    payload = result.model_dump(mode="json")

    if args.json:
        print(json.dumps(payload, indent=2, default=str))
        return 0 if result.ok else 1

    print(f"ClearFills Orphan-Stop Watchdog Check (v{__version__})")
    print("-" * 76)
    status_tag = _fmt_status("PASS" if result.ok else "FAIL")
    print(
        f"  {status_tag} ok={result.ok} checked={result.checked_positions} "
        f"exempt={result.exempt_positions} protected={result.protected_positions} orphans={len(result.alerts)}"
    )
    for alert in result.alerts:
        print(
            f"  {_fmt_status('FAIL')} {alert.symbol:<6s} pos={alert.position_qty:g} "
            f"covered={alert.covered_stop_qty:g} uncovered={alert.uncovered_qty:g} [{alert.reason_code}]"
        )
    for ord_spec in result.protective_orders:
        print(
            f"  {_fmt_status('WARN')} Suggested protective stop: {ord_spec['side']} {ord_spec['quantity']:g} "
            f"{ord_spec['symbol']} STOP @ {ord_spec['stop_price']}"
        )
    print("-" * 76)
    return 0 if result.ok else 1



def _cmd_workspace(args: argparse.Namespace) -> int:
    from clearfills.workspace import UserContentStore

    store = UserContentStore(Path(args.root))
    action = args.ws_action
    if action == "list":
        users = store.list_users()
        print(json.dumps({"users": users, "count": len(users)}, indent=2))
        return 0
    ws = store.for_user(args.user, ensure=(action == "init"))
    if action == "init":
        print(json.dumps(ws.summary(), indent=2))
        return 0
    if action == "summary":
        print(json.dumps(ws.summary(), indent=2))
        return 0
    if action == "check-hygiene":
        issues = ws.check_hygiene()
        print(json.dumps({"user_id": ws.user_id, "clean": not issues, "issues": issues}, indent=2))
        return 0 if not issues else 2
    return 1


def _cmd_radar(extra: list[str]) -> int:
    from clearfills.radar.__main__ import main as radar_main

    return int(radar_main(extra or ["--help"]))


def _cmd_sleeve(extra: list[str]) -> int:
    if not extra or extra[0] in {"-h", "--help"}:
        print("Usage: clearfills sleeve momentum [rebalance|mark] ...")
        return 0
    if extra[0] == "momentum":
        from clearfills.sleeves.momentum import main as mom_main

        try:
            return int(mom_main(extra[1:] or ["--help"]))
        except (FileNotFoundError, ValueError) as exc:
            print(f"clearfills sleeve momentum: {exc}", file=sys.stderr)
            return 2
    print(f"Unknown sleeve: {extra[0]}", file=sys.stderr)
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clearfills",
        description="ClearFills — Deterministic Ed25519 pre-trade risk firewall, MCP server, and IBKR execution guard.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"clearfills {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Generate a safe commented .clearfills.yaml configuration.")
    p_init.add_argument("--mode", choices=["paper", "live"], default="paper", help="Execution mode (default: paper).")
    p_init.add_argument("--host", default="127.0.0.1", help="IB Gateway/TWS host (default: 127.0.0.1).")
    p_init.add_argument("--port", type=int, default=None, help="IB Gateway/TWS port (default: 4002 paper / 4001 live).")
    p_init.add_argument("--output", type=Path, default=Path(DEFAULT_CONFIG_FILENAME), help="Output YAML path (default: .clearfills.yaml).")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file.")

    # link-desk
    p_link = sub.add_parser(
        "link-desk",
        help="Write or update .clearfills.yaml with pinned passkey SPKI keys, execution mode, and IBKR port (fail-closed).",
    )
    p_link.add_argument("--config", type=Path, default=None, help="Path to .clearfills.yaml (default: .clearfills.yaml).")
    p_link.add_argument("--output", type=Path, default=None, help="Alias for --config.")
    p_link.add_argument("--api-key", default=None, help="ClearFills Cloud API key (validated & masked; never saved in YAML).")
    p_link.add_argument(
        "--api-url",
        default=os.environ.get("CLEARFILLS_API_URL") or DEFAULT_API_URL,
        help=f"ClearFills Cloud API URL (default: {DEFAULT_API_URL}).",
    )
    p_link.add_argument(
        "--passkey-spki",
        action="append",
        default=[],
        help="WebAuthn SPKI public key (base64/base64url DER or PEM file path). Repeatable.",
    )
    p_link.add_argument("--replace-passkeys", action="store_true", help="Replace existing pinned passkeys instead of merging.")
    p_link.add_argument("--credential-id", action="append", default=[], help="Optional pinned WebAuthn credential ID. Repeatable.")
    p_link.add_argument("--mode", choices=["paper", "live"], default=None, help="Target execution mode (paper or live).")
    p_link.add_argument("--port", type=int, default=None, help="IB Gateway/TWS port (4002/7497 paper; 4001/7496 live).")
    p_link.add_argument("--host", default=None, help="IB Gateway/TWS host (must be loopback unless allow_tailnet_relay).")
    p_link.add_argument("--account-id", default=None, help="IBKR account ID (DU* for paper; U* required for live).")
    p_link.add_argument("--authority-pubkey", default=None, help="Optional Ed25519 verify-only authority public key PEM or file.")
    p_link.add_argument("--confirm-above-usd", type=float, default=None, help="Human confirmation threshold in USD.")
    p_link.add_argument("--verify-cloud", action="store_true", help="Verify API key and fetch passkey SPKIs from ClearFills Cloud.")
    p_link.add_argument("--json", action="store_true", help="Output structured JSON summary.")

    # doctor
    p_doc = sub.add_parser("doctor", help="Run 6 diagnostic checks on local config, IBKR, Cloud auth, and audit chain.")
    p_doc.add_argument("--config", type=Path, default=None, help="Path to .clearfills.yaml.")
    p_doc.add_argument("--json", action="store_true", help="Output diagnostics as JSON.")
    p_doc.add_argument("--api-url", default=DEFAULT_API_URL, help=f"ClearFills Cloud API URL (default: {DEFAULT_API_URL}).")

    # rules
    p_rules = sub.add_parser("rules", help="Show the risk rules ClearFills Cloud enforces for your account.")
    p_rules.add_argument("--json", action="store_true", help="Output the rules as JSON.")
    p_rules.add_argument("--api-url", default=None, help=f"ClearFills Cloud API URL (default: {DEFAULT_API_URL}).")
    p_rules.add_argument("--api-key", default=None, help="Override CLEARFILLS_API_KEY.")

    # audit
    p_audit = sub.add_parser("audit", help="Show recent ClearFills Cloud audit-log decisions and verify the hash chain.")
    p_audit.add_argument("--last", type=int, default=10, help="Number of recent entries to show (default: 10, max 500).")
    p_audit.add_argument("--json", action="store_true", help="Output entries and chain status as JSON.")
    p_audit.add_argument("--api-url", default=None, help=f"ClearFills Cloud API URL (default: {DEFAULT_API_URL}).")
    p_audit.add_argument("--api-key", default=None, help="Override CLEARFILLS_API_KEY.")

    # mcp
    p_mcp = sub.add_parser("mcp", help="Run the ClearFills stdio MCP server (local firewall by default, or --cloud / --ibkr).")
    p_mcp.add_argument(
        "--cloud",
        action="store_true",
        help="Run in ClearFills Cloud Trading OS MCP mode (20 tools; requires CLEARFILLS_API_KEY).",
    )
    p_mcp.add_argument("--ibkr", action="store_true", help="Run the IBKR broker execution MCP server (clearfills-desk).")

    # proxy
    p_proxy = sub.add_parser(
        "proxy",
        help="Wrap any upstream broker MCP server (e.g. alpaca-mcp-server) with ClearFills pre-trade risk enforcement.",
    )
    p_proxy.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Path to RiskPolicy YAML, .clearfills.yaml, or clearfills.desk/v1 spec (default: strict RiskPolicy defaults).",
    )
    p_proxy.add_argument(
        "--upstream",
        default=None,
        help='Upstream MCP server command (e.g. "uvx alpaca-mcp-server") or https:// Streamable HTTP MCP URL.',
    )
    p_proxy.add_argument(
        "--upstream-url",
        default=None,
        metavar="URL",
        help='Remote Streamable HTTP MCP server URL (e.g. "https://broker.example.com/mcp").',
    )
    p_proxy.add_argument(
        "--upstream-header",
        action="append",
        default=[],
        metavar="NAME:VALUE",
        help='HTTP header for --upstream-url (repeatable; expands ${ENV_VAR}, e.g. "Authorization: Bearer ${TOKEN}").',
    )
    p_proxy.add_argument(
        "--upstream-timeout",
        type=float,
        default=30.0,
        metavar="SECONDS",
        help="HTTP request timeout in seconds for --upstream-url (default: 30.0).",
    )
    p_proxy.add_argument(
        "--adapter",
        choices=["alpaca", "auto", "config", "polymarket", "hyperliquid", "robinhood", "coinbase", "x402"],
        default="alpaca",
        help="Upstream MCP tool schema adapter (default: alpaca; built-ins: alpaca, polymarket, hyperliquid, robinhood, coinbase, x402; or 'config' with --adapter-config).",
    )
    p_proxy.add_argument(
        "--adapter-config",
        type=Path,
        default=None,
        help="YAML mapping file when --adapter config is used.",
    )
    p_proxy.add_argument(
        "--demo",
        action="store_true",
        help="Run a zero-dependency 6-scenario adversarial proxy walkthrough and print the SHA-256 report.",
    )
    p_proxy.add_argument(
        "--inspect",
        default=None,
        metavar="CMD",
        help="Connect to an upstream MCP command, call tools/list, and print a starter YAML adapter mapping.",
    )
    p_proxy.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="State directory for authority keys, kill-switch, held orders, and SHA-256 ledger (default: ~/.clearfills/proxy-state or CLEARFILLS_DATA_DIR; ephemeral temp dir for --demo).",
    )
    p_proxy.add_argument(
        "--confirm-above-usd",
        type=float,
        default=None,
        help="Hold compliant orders above this notional USD locally for out-of-band confirmation (0 holds all orders).",
    )
    p_proxy.add_argument(
        "--no-confirm",
        action="store_true",
        help="Forward all policy-compliant orders without holding for confirmation.",
    )
    p_proxy.add_argument(
        "--no-auto-hydrate",
        action="store_true",
        help="Do not proactively call upstream account/positions read tools if passive cache is cold/stale.",
    )
    p_proxy.add_argument(
        "--allow-unhydrated",
        action="store_true",
        help="Allow fallback paper snapshot if upstream provides no account read tool (unsafe for live funds).",
    )
    p_proxy.add_argument(
        "--allow-passthrough",
        action="store_true",
        help="Permit unrecognized non-order upstream tools (explicit risk-altering tools remain blocked).",
    )
    p_proxy.add_argument(
        "--no-pin-schema",
        action="store_true",
        help="Disable default Trust-On-First-Use (TOFU) tools/list schema & description pinning.",
    )
    p_proxy.add_argument(
        "--observe",
        action="store_true",
        help="Shadow audit mode: evaluate every order and log OBSERVE_WOULD_VETO / OBSERVE_WOULD_ALLOW while forwarding upstream.",
    )
    p_proxy.add_argument("--report", action="store_true", help="Print shadow/enforce audit summary from --state-dir and exit.")
    p_proxy.add_argument(
        "--cloud",
        action="store_true",
        help="Bridge held orders above --confirm-above-usd to ClearFills Cloud Touch ID approval and dispatch upon approval.",
    )
    p_proxy.add_argument(
        "--cloud-url",
        default=None,
        help="ClearFills Cloud API URL for --cloud bridge (default: https://api.clearfills.com).",
    )
    p_proxy.add_argument("--api-key", default=None, help="Override CLEARFILLS_API_KEY for --cloud.")
    p_proxy.add_argument(
        "--cloud-timeout",
        type=float,
        default=300.0,
        help="Timeout in seconds waiting for --cloud Touch ID approval (default: 300.0).",
    )
    p_proxy.add_argument(
        "--cloud-poll-interval",
        type=float,
        default=2.0,
        help="Poll interval in seconds for --cloud approval status (default: 2.0).",
    )
    p_proxy.add_argument(
        "--async-holds",
        action="store_true",
        help="Return HELD_FOR_CONFIRMATION immediately with hold_id/approval_url instead of blocking on approval.",
    )
    p_proxy.add_argument(
        "--wait-for-approval-seconds",
        type=float,
        default=None,
        help="Wait window in seconds for --cloud approval before timing out (0 enables non-blocking --async-holds).",
    )
    p_proxy.add_argument(
        "--upstream-env",
        action="append",
        default=[],
        metavar="VAR",
        help="Extra environment variable name allowed through to the upstream broker subprocess (repeatable).",
    )
    p_proxy.add_argument(
        "--passkey-spki",
        action="append",
        default=[],
        help="Pinned WebAuthn SPKI public key for local --cloud WebAuthn verification (repeatable).",
    )
    p_proxy.add_argument(
        "--allow-unpinned-cloud",
        action="store_true",
        help="Allow --cloud without pinned passkey SPKIs (paper/dev only; unsafe for live funds).",
    )
    p_proxy.add_argument("--list-held", action="store_true", help="List held orders in --state-dir and exit.")
    p_proxy.add_argument(
        "--confirm",
        default=None,
        metavar="HOLD_ID",
        help="Confirm a held order ID interactively and forward it (requires --upstream/--upstream-url and matching --state-dir).",
    )
    p_proxy.add_argument(
        "--allow-non-interactive",
        action="store_true",
        help="Allow --confirm without an interactive TTY (unsafe when shell-equipped agents share this login).",
    )
    p_proxy.add_argument("--reject", default=None, metavar="HOLD_ID", help="Reject a held order ID.")
    p_proxy.add_argument("--reason", default="Rejected by operator", help="Reason when rejecting a held order.")
    p_proxy.add_argument("--json", action="store_true", help="Output --report as JSON.")

    # wrap
    p_wrap = sub.add_parser(
        "wrap",
        help="Auto-discover Claude, Cursor, and Codex MCP configs and wrap trading MCP servers with `clearfills proxy`.",
    )
    p_wrap.add_argument("--config", type=Path, default=None, help="Explicit path to MCP config (.json or .toml).")
    p_wrap.add_argument("--server", default=None, help="Explicit MCP server name to wrap.")
    p_wrap.add_argument(
        "--enforce",
        action="store_true",
        help="Wrap in active enforcement mode (default: --observe shadow mode for safe onboarding).",
    )
    p_wrap.add_argument("--policy", type=Path, default=None, help="Optional policy YAML passed via --policy.")
    p_wrap.add_argument(
        "--adapter-config",
        type=Path,
        default=None,
        help="Declarative BrokerAdapterSpec YAML passed via --adapter config --adapter-config <path> (required for non-Alpaca servers).",
    )
    p_wrap.add_argument("--dry-run", action="store_true", help="Preview config rewrites without modifying files.")
    p_wrap.add_argument("--json", action="store_true", help="Output structured JSON report.")

    # unwrap
    p_unwrap = sub.add_parser(
        "unwrap",
        help="Restore ClearFills-wrapped MCP servers back to their original upstream command.",
    )
    p_unwrap.add_argument("--config", type=Path, default=None, help="Explicit path to MCP config (.json or .toml).")
    p_unwrap.add_argument("--server", default=None, help="Specific wrapped MCP server name to unwrap.")
    p_unwrap.add_argument("--dry-run", action="store_true", help="Preview unwrap changes without modifying files.")
    p_unwrap.add_argument("--json", action="store_true", help="Output structured JSON report.")

    # watch
    p_watch = sub.add_parser("watch", help="Watch ClearFills Cloud for 1-Tap approved orders and execute via IBKR.")
    p_watch.add_argument("--config", type=Path, default=None, help="Path to .clearfills.yaml (auto-discovered if omitted).")
    p_watch.add_argument("--state-dir", type=Path, default=Path(".clearfills_state"))
    p_watch.add_argument("--dry-run", action="store_true", help="Validate quotes & mint attestations without submitting orders.")
    p_watch.add_argument("--once", action="store_true", help="Run a single poll cycle and exit.")
    p_watch.add_argument("--watchdog", action="store_true", help="Run the post-trade Orphan-Stop Watchdog on every poll cycle.")
    p_watch.add_argument("--halt-on-orphan", action="store_true", help="Trip KillSwitch if --watchdog detects an uncovered non-exempt position.")
    p_watch.add_argument("--interval", type=float, default=3.0, help="Poll interval in seconds (default: 3.0).")
    p_watch.add_argument("--max-slippage-bps", type=float, default=50.0, help="Max slippage guard in bps (default: 50.0).")
    p_watch.add_argument("--api-url", default=None, help="Override ClearFills Cloud API URL.")
    p_watch.add_argument("--api-key", default=None, help="Override CLEARFILLS_API_KEY.")

    # sync
    sub.add_parser(
        "desk",
        add_help=False,
        help="Desk spec commands (clearfills.desk/v1): `clearfills desk init`, `clearfills desk check-config ...`. "
        "Same as `clearfills-desk`.",
    )

    p_sync = sub.add_parser("sync", help="Sync IBKR, EVM wallet, or local snapshot to ClearFills Cloud.")
    p_sync.add_argument("source", choices=["ibkr", "evm", "file"], help="Snapshot source to sync.")

    # sync-equity
    p_sync_eq = sub.add_parser(
        "sync-equity",
        help="Push a live broker account equity & net exposure snapshot into the local SQLite WAL firewall state store.",
    )
    p_sync_eq.add_argument("--equity", type=float, required=True, metavar="USD", help="Current live broker account equity in USD.")
    p_sync_eq.add_argument("--net-exposure", type=float, default=None, metavar="USD", help="Current signed net exposure in USD.")
    p_sync_eq.add_argument("--day-start-equity", type=float, default=None, metavar="USD", help="Optional day-start equity baseline in USD.")
    p_sync_eq.add_argument("--account", default="default", help="Account/session key in equity_snapshots (default: default).")
    p_sync_eq.add_argument("--trading-date", default=None, metavar="YYYY-MM-DD", help="Optional ISO trading date (default: current UTC date).")
    p_sync_eq.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="State directory containing firewall_state.sqlite3 (default: ~/.clearfills/proxy-state or CLEARFILLS_DATA_DIR).",
    )
    p_sync_eq.add_argument("--json", action="store_true", help="Output synced snapshot record as JSON.")

    # validate
    p_val = sub.add_parser(
        "validate",
        help="Validate .clearfills.yaml and IBKR safety guards, or (with --returns/--trial-ledger/--forward-log) a track record offline.",
    )
    p_val.add_argument("--config", type=Path, default=None, help="Path to .clearfills.yaml (auto-discovered if omitted).")
    ev = p_val.add_argument_group("evidence (offline; see docs/EVIDENCE.md)")
    ev.add_argument("--returns", type=Path, default=None, help="CSV of per-period returns (column 'return', or one number per line).")
    ev.add_argument("--trials", type=int, default=None, help="Number of strategy variants tried (N for the Deflated Sharpe).")
    ev.add_argument("--trial-ledger", type=Path, default=None, help="clearfills.trial-ledger/v1 JSONL; verified, and its count used as N.")
    ev.add_argument("--forward-log", type=Path, action="append", default=[], help="clearfills.forward-call/v1 JSONL chain to verify. Repeatable.")
    ev.add_argument("--outcomes", type=Path, default=None, help='JSON {"YYYY-MM-DD": {"SYM": true_if_closed_up}} to score forward calls.')
    ev.add_argument("--min-dsr", type=float, default=None, help="Fail unless the Deflated Sharpe probability is at least this (e.g. 0.95).")
    ev.add_argument("--sr-variance", type=float, default=None, help="Cross-trial variance of Sharpe ratios, if known.")
    ev.add_argument("--json", action="store_true", help="Print the evidence report as JSON.")

    # redteam
    p_rt = sub.add_parser("redteam", help="Run a 3-step live or offline firewall & replay-protection check.")
    p_rt.add_argument("--local", action="store_true", help="Run 100%% offline against local FirewallService.")
    p_rt.add_argument("--url", default=DEFAULT_CHALLENGE_MCP_URL, help=f"Public MCP challenge URL (default: {DEFAULT_CHALLENGE_MCP_URL}).")

    # benchmark
    p_bench = sub.add_parser(
        "benchmark",
        help="Run the 29-scenario adversarial safety benchmark against the local FirewallService.",
    )
    p_bench.add_argument("--json", action="store_true", help="Output structured JSON report.")

    # compile-policy
    p_cp = sub.add_parser(
        "compile-policy",
        help="Deterministically compile plain-English risk rules into a verified RiskPolicy YAML.",
        description=(
            "Deterministically compile plain-English risk rules into a verified RiskPolicy YAML.\n\n"
            "Shell quoting tip: always wrap rules in SINGLE QUOTES so your shell does not expand\n"
            "$25k / $2,500 as empty environment variables (e.g. 'max $25k notional' -> 'max 5k notional'):\n"
            "  clearfills compile-policy 'limit orders only, require stop-loss on active equities, max $25k notional, -2% daily drawdown kill-switch'"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_cp.add_argument(
        "rules",
        help="Plain-English trading and risk constraints to compile (wrap in single quotes to protect $ amounts).",
    )
    p_cp.add_argument(
        "--pack",
        choices=["default", "ca-holdco"],
        default=None,
        help="Optional compliance pack (e.g. ca-holdco for Canadian HoldCo/CCPC/PFIC rules).",
    )
    p_cp.add_argument("--json", action="store_true", help="Output structured JSON result.")
    p_cp.add_argument("--output", type=Path, default=None, help="Optional path to write compiled policy YAML.")

    # serve
    p_srv = sub.add_parser("serve", help="Start the local FastAPI HTTP firewall server (requires clearfills[server]).")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_srv.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080).")

    # schema
    p_schema = sub.add_parser(
        "schema",
        help="Print strict JSON Schemas for RiskPolicy, BrokerAdapterSpec, and ClearFillsRule.",
    )
    p_schema.add_argument(
        "target",
        nargs="?",
        choices=["policy", "adapter", "rule", "all"],
        default="all",
        help="Schema target (default: all).",
    )
    p_schema.add_argument("--json", action="store_true", help="Output schemas as JSON (default output is JSON).")

    # validate-adapter
    p_val_adp = sub.add_parser(
        "validate-adapter",
        help="Strictly validate a BrokerAdapterSpec YAML or built-in adapter name (polymarket, hyperliquid, robinhood, coinbase, x402, alpaca) with adversarial dry-run checks.",
    )
    p_val_adp.add_argument(
        "adapter_path",
        type=str,
        help="Path to declarative adapter YAML, or built-in adapter name (alpaca|polymarket|hyperliquid|robinhood|coinbase|x402).",
    )
    p_val_adp.add_argument("--json", action="store_true", help="Output structured JSON verification proof.")

    # watchdog
    p_wd = sub.add_parser(
        "watchdog",
        help="Run the active post-trade Orphan-Stop Watchdog reconciliation check or built-in --demo.",
    )
    p_wd.add_argument("--check", action="store_true", help="Reconcile open positions against working protective stop orders.")
    p_wd.add_argument("--demo", action="store_true", help="Run a zero-dependency orphan-stop detection demo.")
    p_wd.add_argument("--positions-json", type=Path, default=None, help="JSON file containing open positions.")
    p_wd.add_argument("--orders-json", type=Path, default=None, help="JSON file containing open orders.")
    p_wd.add_argument("--config", type=Path, default=None, help="Optional .clearfills.yaml for IBKR portfolio check.")
    p_wd.add_argument("--policy", type=Path, default=None, help="Optional RiskPolicy YAML to read stop-exempt sleeves.")
    p_wd.add_argument("--exempt-symbol", action="append", default=[], help="Stop-exempt symbol (repeatable).")
    p_wd.add_argument(
        "--halt-on-orphan",
        action="store_true",
        help="Trip KillSwitch if uncovered positions are detected (requires --state-dir).",
    )
    p_wd.add_argument("--stop-pct", type=float, default=0.05, help="Fallback stop distance pct (default: 0.05).")
    p_wd.add_argument("--state-dir", type=Path, default=None, help="State directory for AuditLedger and KillSwitch.")
    p_wd.add_argument("--json", action="store_true", help="Output structured JSON report.")

    # prove
    p_prove = sub.add_parser(
        "prove",
        help="Verify a RiskPolicy YAML (tighten-only diff, probe suite, optional --smt Z3 proof) or generate a TLSNotary fill proof.",
    )
    p_prove.add_argument(
        "policy_path",
        nargs="?",
        type=Path,
        default=None,
        help="Path to RiskPolicy YAML (runs policy prover when provided).",
    )
    p_prove.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional baseline RiskPolicy YAML for monotone tighten-only comparison.",
    )
    p_prove.add_argument(
        "--smt",
        action="store_true",
        help="Run formal Z3 SMT proofs over declarative RiskPolicy bounds and clearfills.rule/v1 ASTs (requires clearfills[smt]).",
    )
    p_prove.add_argument(
        "--broker",
        choices=["alpaca", "alpaca_paper", "kalshi", "ibkr_flex"],
        default="alpaca",
        help="Broker redaction profile for TLSNotary mode (default: alpaca).",
    )
    p_prove.add_argument("--order-id", default="", help="Broker order ID (or IBKR Flex query ID).")
    p_prove.add_argument("--output", type=Path, default=None, help="Output .presentation.tlsn file path.")
    p_prove.add_argument("--notary-host", default="notary.clearfills.com", help="TLSNotary notary server host.")
    p_prove.add_argument("--notary-port", type=int, default=7047, help="TLSNotary notary server port (default: 7047).")
    p_prove.add_argument("--no-notary-tls", action="store_true", help="Disable TLS when connecting to local dev notary.")
    p_prove.add_argument("--server-name", default=None, help="Override broker TLS server hostname.")
    p_prove.add_argument("--request-path", default=None, help="Override broker HTTP request path.")
    p_prove.add_argument("--tlsn-bin", type=Path, default=None, help="Explicit path to tlsn / tlsn-prover binary.")
    p_prove.add_argument("--max-sent-data", type=int, default=4096, help="Max MPC-TLS sent bytes (default: 4096).")
    p_prove.add_argument("--max-recv-data", type=int, default=16384, help="Max MPC-TLS recv bytes (default: 16384).")
    p_prove.add_argument("--plan-only", action="store_true", help="Output byte-range RedactionPlan without running MPC-TLS.")
    p_prove.add_argument("--install-hint", action="store_true", help="Print TLSNotary CLI installation instructions and exit.")
    p_prove.add_argument("--json", action="store_true", help="Output structured JSON.")

    # verify-proof
    p_vproof = sub.add_parser(
        "verify-proof",
        help="Verify a TLSNotary (.presentation.tlsn) or Ed25519 notary envelope (.json) fill proof.",
    )
    p_vproof.add_argument("proof_path", type=Path, help="Path to .presentation.tlsn or Ed25519 notary JSON bundle.")
    p_vproof.add_argument("--server-name", default=None, help="Expected broker TLS server name (required for .presentation.tlsn).")
    p_vproof.add_argument("--notary-pubkey", type=Path, default=None, help="Path to trusted notary public key PEM file.")
    p_vproof.add_argument("--tlsn-bin", type=Path, default=None, help="Explicit path to tlsn / tlsn-verifier binary.")
    p_vproof.add_argument("--json", action="store_true", help="Output structured JSON with explicit trust_level.")

    ws_p = sub.add_parser("workspace", help="Manage isolated per-user ClearFills workspaces")
    ws_p.add_argument("--root", default=".clearfills-data", help="Base directory for user workspaces")
    ws_sub = ws_p.add_subparsers(dest="ws_action", required=True)
    ws_sub.add_parser("list", help="List user workspaces")
    for act, desc in [
        ("init", "Initialize a user workspace layout"),
        ("summary", "Print workspace metadata summary"),
        ("check-hygiene", "Scan workspace for secrets or unmasked account IDs"),
    ]:
        p_act = ws_sub.add_parser(act, help=desc)
        p_act.add_argument("--user", required=True, help="User ID slug")

    sub.add_parser("radar", add_help=False, help="Run the Opportunity Radar engine (delegates args)")
    sub.add_parser("sleeve", add_help=False, help="Run paper-only simulated strategy sleeves (e.g. momentum)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)

    if extra and args.command not in {"mcp", "sync", "desk", "radar", "sleeve"}:
        parser.error(f"unrecognized arguments: {' '.join(extra)}")

    if args.command == "desk":
        from clearfills_desk.cli import main as desk_main

        return int(desk_main(extra or ["--help"]))
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "link-desk":
        return _cmd_link_desk(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    if args.command == "rules":
        return _cloud_cmd(_cmd_rules, args)
    if args.command == "audit":
        return _cloud_cmd(_cmd_audit, args)
    if args.command == "mcp":
        return _cmd_mcp(args, extra)
    if args.command == "proxy":
        return _cmd_proxy(args)
    if args.command == "wrap":
        return _cmd_wrap(args)
    if args.command == "unwrap":
        return _cmd_unwrap(args)
    if args.command == "watch":
        return _cmd_watch(args)
    if args.command == "sync":
        return _cmd_sync(args, extra)
    if args.command == "sync-equity":
        return _cmd_sync_equity(args)
    if args.command == "validate":
        return _cmd_validate(args)
    if args.command == "redteam":
        return _cmd_redteam(args)
    if args.command == "benchmark":
        return _cmd_benchmark(args)
    if args.command == "compile-policy":
        return _cmd_compile_policy(args)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "schema":
        return _cmd_schema(args)
    if args.command == "validate-adapter":
        return _cmd_validate_adapter(args)
    if args.command == "watchdog":
        return _cmd_watchdog(args)
    if args.command == "prove":
        return _cmd_prove(args)
    if args.command == "verify-proof":
        return _cmd_verify_proof(args)
    if args.command == "workspace":
        return _cmd_workspace(args)
    if args.command == "radar":
        return _cmd_radar(extra)
    if args.command == "sleeve":
        return _cmd_sleeve(extra)
    return 1


if __name__ == "__main__":
    sys.exit(main())
