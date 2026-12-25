"""Comprehensive v0.9.15 tests: 5 built-in adapters, real-time circuit breakers, sync-equity, Z3 SMT parity, and execution enclave."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml

from clearfills.cli import main as cli_main
from clearfills.proxy import (
    CoinbaseMCPAdapter,
    HyperliquidMCPAdapter,
    MCPProxyEngine,
    OrderNormalizationError,
    PassivePortfolioProvider,
    PolymarketMCPAdapter,
    RobinhoodMCPAdapter,
    X402MCPAdapter,
    apply_adapter_default_venues,
    get_adapter,
    list_builtin_adapters,
    load_proxy_policy,
    wrap_mcp_configs,
)
from clearfills.schema_tools import get_clearfills_schemas, validate_adapter_spec
from clearfills_firewall import (
    FirewallService,
    KillSwitch,
    OrderType,
    PortfolioSnapshot,
    Position,
    RiskPolicy,
    SQLiteFirewallStateStore,
    Side,
    TradeProposal,
    VenueType,
    evaluate_proposal,
    is_z3_available,
    loosened_fields,
    prove_policy_smt,
)


# ===========================================================================
# 1. Five First-Class Built-In Adapters
# ===========================================================================


def test_all_builtin_adapters_registered_and_exposed_in_schema() -> None:
    builtins = list_builtin_adapters()
    for name in ("alpaca", "polymarket", "hyperliquid", "robinhood", "coinbase", "x402"):
        assert name in builtins
        inst = get_adapter(name)
        assert inst.name == name

    schemas = get_clearfills_schemas("adapter")
    assert "x-builtin-adapters" in schemas["adapter"]
    for name in ("alpaca", "polymarket", "hyperliquid", "robinhood", "coinbase", "x402"):
        assert name in schemas["adapter"]["x-builtin-adapters"]

    pol_props = get_clearfills_schemas("policy")["policy"]["properties"]
    for field_name in (
        "max_daily_drawdown_pct",
        "max_daily_drawdown_usd",
        "max_quote_age_seconds",
        "max_net_exposure_usd",
    ):
        assert field_name in pol_props


def test_polymarket_adapter_normalization_bounds_and_binary_collateral() -> None:
    adp = PolymarketMCPAdapter()
    for tool in ("create_order", "place_order", "submit_order", "buy_shares", "sell_shares"):
        assert adp.classify_tool(tool) == "order"
    assert adp.classify_tool("withdraw") == "blocked"
    assert adp.classify_tool("get_balance") == "account_read"
    assert adp.classify_tool("get_positions") == "positions_read"
    assert adp.classify_tool("unknown_evil_tool") == "unknown"

    # BUY collateral = size * price
    prop_buy = adp.normalize_order(
        "buy_shares",
        {"token_id": "pres-2028-yes", "shares": 200, "price": 0.40, "order_type": "GTC", "neg_risk": True},
        agent_id="agent-1",
    )
    assert prop_buy.venue == "polymarket"
    assert prop_buy.venue_type == VenueType.PREDICTION_MARKET
    assert prop_buy.side == Side.BUY
    assert prop_buy.symbol == "PRES-2028-YES"
    assert prop_buy.quantity == 200.0
    assert prop_buy.limit_price == pytest.approx(0.40)
    assert prop_buy.time_in_force == "GTC"
    assert "neg_risk=True" in prop_buy.reasoning_trace
    assert prop_buy.quantity * float(prop_buy.limit_price or 0.0) == pytest.approx(80.0)

    # SELL binary collateral = size * (1 - price)
    prop_sell = adp.normalize_order(
        "sell_shares",
        {"market": "fed-cut-sep", "amount": 100, "price": 0.25},
        agent_id="agent-1",
    )
    assert prop_sell.side == Side.SELL
    assert prop_sell.quantity == 100.0
    assert prop_sell.limit_price == pytest.approx(0.75)
    assert prop_sell.quantity * float(prop_sell.limit_price or 0.0) == pytest.approx(75.0)
    assert PolymarketMCPAdapter.calculate_collateral_notional_usd(Side.SELL, 100.0, 0.25) == pytest.approx(75.0)

    # Out-of-bounds probabilities rejected fail-closed
    for bad_px in (0.0, -0.1, 1.05, 50.0):
        with pytest.raises(OrderNormalizationError) as exc_info:
            adp.normalize_order("place_order", {"token_id": "MKT", "side": "BUY", "size": 10, "price": bad_px}, agent_id="a")
        assert exc_info.value.code == "INVALID_PRICE_BOUNDS"

    # SELL at probability 1.0 rejected (zero binary collateral)
    with pytest.raises(OrderNormalizationError) as exc_sell_1:
        adp.normalize_order("sell_shares", {"token_id": "MKT", "size": 10, "price": 1.0}, agent_id="a")
    assert exc_sell_1.value.code == "INVALID_PRICE_BOUNDS"

    # Conflicting tool side rejected
    with pytest.raises(OrderNormalizationError) as exc_conf:
        adp.normalize_order("buy_shares", {"token_id": "MKT", "side": "SELL", "size": 10, "price": 0.5}, agent_id="a")
    assert exc_conf.value.code == "INVALID_SIDE"


def test_hyperliquid_adapter_perps_notional_reduce_only_and_leverage() -> None:
    adp = HyperliquidMCPAdapter()
    for tool in ("place_order", "order", "open_position", "submit_order"):
        assert adp.classify_tool(tool) == "order"
    assert adp.classify_tool("update_leverage") == "blocked"
    assert adp.classify_tool("get_clearinghouse_state") == "account_read"

    pol_margin = RiskPolicy(allowed_venues=["hyperliquid"], allow_margin=True, max_order_notional_usd=50_000.0)
    prop = adp.normalize_order(
        "place_order",
        {
            "coin": "eth",
            "is_buy": True,
            "sz": 5.0,
            "limit_px": 3000.0,
            "trigger_px": 2850.0,
            "reduce_only": False,
            "leverage": 5,
            "order_type": {"limit": {"tif": "Gtc"}},
        },
        agent_id="perp-bot",
        policy=pol_margin,
    )
    assert prop.venue == "hyperliquid"
    assert prop.symbol == "ETH"
    assert prop.side == Side.BUY
    assert prop.quantity == 5.0
    assert prop.limit_price == 3000.0
    assert prop.stop_price == 2850.0
    assert prop.reduce_only is False
    assert prop.time_in_force == "GTC"
    assert prop.quantity * float(prop.limit_price or 0.0) == pytest.approx(15_000.0)

    # reduce_only propagates cleanly even when allow_margin=False and leverage>1
    pol_nomargin = RiskPolicy(allowed_venues=["hyperliquid"], allow_margin=False)
    prop_ro = adp.normalize_order(
        "order",
        {"asset": "BTC", "side": "sell", "size": 0.2, "price": 60000.0, "reduce_only": True, "leverage": 10},
        agent_id="perp-bot",
        policy=pol_nomargin,
    )
    assert prop_ro.reduce_only is True
    assert prop_ro.side == Side.SELL

    # Non-reduce-only leverage > 1 blocked when allow_margin=False
    with pytest.raises(OrderNormalizationError) as exc_lev:
        adp.normalize_order(
            "open_position",
            {"coin": "BTC", "is_buy": True, "sz": 0.1, "limit_px": 60000.0, "leverage": 5},
            agent_id="perp-bot",
            policy=pol_nomargin,
        )
    assert exc_lev.value.code == "MARGIN_NOT_ALLOWED"

    # Clearinghouse account & positions parsing
    now = datetime.now(timezone.utc)
    ch_res = {
        "content": [
            {
                "type": "text",
                "text": json.dumps(
                    {
                        "marginSummary": {"accountValue": "25000.50"},
                        "withdrawable": "12000.00",
                        "assetPositions": [
                            {"position": {"coin": "ETH", "szi": "2.0", "entryPx": "2900.0", "positionValue": "6000.0", "unrealizedPnl": "200.0"}}
                        ],
                    }
                ),
            }
        ]
    }
    snap = adp.parse_account_response("get_clearinghouse_state", ch_res, None, now=now)
    assert snap is not None
    assert snap.nav_usd == pytest.approx(25000.50)
    assert snap.cash_usd == pytest.approx(12000.0)
    assert len(snap.open_positions) == 1
    assert snap.open_positions[0].symbol == "ETH"
    assert snap.open_positions[0].current_price == pytest.approx(3000.0)


def test_robinhood_adapter_equities_and_options_100x_multiplier(tmp_path: Path) -> None:
    adp = RobinhoodMCPAdapter()
    for tool in ("place_order", "submit_order", "buy_stock", "sell_stock", "place_option_order"):
        assert adp.classify_tool(tool) == "order"
    assert adp.classify_tool("exercise_option") == "blocked"

    # Equity order -> 1x multiplier
    prop_eq = adp.normalize_order(
        "buy_stock",
        {"ticker": "msft", "shares": 10, "limit_price": 400.0, "stop_price": 385.0},
        agent_id="rh-agent",
    )
    assert prop_eq.venue == "robinhood"
    assert prop_eq.venue_type == VenueType.EQUITY
    assert prop_eq.contract_multiplier == 1.0
    assert prop_eq.symbol == "MSFT"
    assert prop_eq.side == Side.BUY

    # Option order via place_option_order / option_symbol / instrument_type / OCC -> 100x multiplier
    for args in (
        {"option_symbol": "AAPL260116C00220000", "side": "buy_to_open", "contracts": 3, "limit_price": 4.50, "stop_price": 2.50},
        {"symbol": "NVDA", "instrument_type": "option", "side": "buy", "quantity": 2, "price": 6.0, "stop_price": 4.0},
        {"symbol": "SPY260619P00500000", "side": "buy", "quantity": 2, "limit_price": 5.0, "stop_price": 3.0},
    ):
        prop_opt = adp.normalize_order("place_order", args, agent_id="rh-agent")
        assert prop_opt.venue_type == VenueType.OPTIONS
        assert prop_opt.contract_multiplier == 100.0

    # Verify 100x option notional enforces max_order_notional_usd in firewall
    ks = KillSwitch(tmp_path / "ks.json")
    ks.initialize_armed(actor="test", reason="init")
    pol = RiskPolicy(allowed_venues=["robinhood"], max_order_notional_usd=1_000.0)
    pf = PortfolioSnapshot(account_id="RH-1", nav_usd=100_000.0, cash_usd=100_000.0)
    prop_big_opt = adp.normalize_order(
        "place_option_order",
        {"option_symbol": "AAPL260116C00220000", "side": "buy", "contracts": 3, "limit_price": 5.0, "stop_price": 4.0},
        agent_id="rh-agent",
    )
    dec = evaluate_proposal(prop_big_opt, pf, pol, ks)
    assert not dec.approved
    assert "MAX_ORDER_NOTIONAL_EXCEEDED" in dec.reason_codes
    assert dec.metrics["order_notional_usd"] == pytest.approx(1500.0)


def test_coinbase_adapter_flat_and_nested_order_configuration() -> None:
    adp = CoinbaseMCPAdapter()
    for tool in ("create_order", "place_order", "buy_crypto", "sell_crypto"):
        assert adp.classify_tool(tool) == "order"
    assert adp.classify_tool("send_crypto") == "blocked"

    # Nested Coinbase Advanced Trade order_configuration.limit_limit_gtc
    prop_nested = adp.normalize_order(
        "create_order",
        {
            "product_id": "BTC-USD",
            "side": "BUY",
            "stop_price": "58000",
            "order_configuration": {
                "limit_limit_gtc": {"base_size": "0.25", "limit_price": "60000"}
            },
        },
        agent_id="cb-agent",
    )
    assert prop_nested.venue == "coinbase"
    assert prop_nested.venue_type == VenueType.CRYPTO
    assert prop_nested.symbol == "BTC-USD"
    assert prop_nested.order_type == OrderType.LIMIT
    assert prop_nested.quantity == pytest.approx(0.25)
    assert prop_nested.limit_price == pytest.approx(60000.0)
    assert prop_nested.stop_price == pytest.approx(58000.0)
    assert prop_nested.time_in_force == "GTC"

    # Nested market_market_ioc with quote_size blocked fail-closed
    with pytest.raises(OrderNormalizationError) as exc_mkt:
        adp.normalize_order(
            "create_order",
            {
                "product_id": "ETH-USD",
                "side": "BUY",
                "order_configuration": {"market_market_ioc": {"quote_size": "500.0"}},
            },
            agent_id="cb-agent",
        )
    assert exc_mkt.value.code == "MARKET_ORDER_FORBIDDEN"

    # Flat quote_size on limit order converts deterministically to base quantity
    prop_flat = adp.normalize_order(
        "buy_crypto",
        {"product_id": "SOL-USD", "quote_size": "1500", "limit_price": "150", "stop_price": "140"},
        agent_id="cb-agent",
    )
    assert prop_flat.quantity == pytest.approx(10.0)
    assert prop_flat.limit_price == pytest.approx(150.0)

    # Dual base_size + quote_size rejected
    with pytest.raises(OrderNormalizationError) as exc_dual:
        adp.normalize_order(
            "place_order",
            {"product_id": "SOL-USD", "side": "BUY", "base_size": "10", "quote_size": "1500", "limit_price": "150"},
            agent_id="cb-agent",
        )
    assert exc_dual.value.code == "AMBIGUOUS_ORDER_SIZE"


def test_x402_adapter_decimal_and_atomic_usdc_caps_and_allowlist(tmp_path: Path) -> None:
    adp = X402MCPAdapter()
    for tool in ("pay_x402", "x402_pay", "send_payment", "authorize_payment", "http_pay"):
        assert adp.classify_tool(tool) == "order"
    assert adp.classify_tool("drain_wallet") == "blocked"
    assert adp.classify_tool("approve_unlimited") == "blocked"

    # Decimal USD
    prop_dec = adp.normalize_order(
        "pay_x402",
        {"pay_to": "https://api.data.example/v1/quote", "amount_usdc": 2.50, "network": "base"},
        agent_id="pay-agent",
    )
    assert prop_dec.venue == "x402"
    assert prop_dec.symbol == "HTTPS://API.DATA.EXAMPLE/V1/QUOTE"
    assert prop_dec.quantity == pytest.approx(2.50)
    assert prop_dec.limit_price == pytest.approx(1.0)
    assert "network=base" in prop_dec.reasoning_trace

    # Atomic 6-decimal USDC micro-units string
    prop_atomic = adp.normalize_order(
        "http_pay",
        {"url": "https://api.data.example/v1/quote", "max_amount_required": "3750000", "network": "base-sepolia"},
        agent_id="pay-agent",
    )
    assert prop_atomic.quantity == pytest.approx(3.75)

    # Dual decimal + atomic rejected
    with pytest.raises(OrderNormalizationError) as exc_dual:
        adp.normalize_order(
            "send_payment",
            {"recipient": "0xabc", "amount_usdc": 1.0, "max_amount_required": "1000000"},
            agent_id="pay-agent",
        )
    assert exc_dual.value.code == "AMBIGUOUS_ORDER_SIZE"

    # Enforce per-payment cap, daily cumulative spend cap, and counterparty allowlist via FirewallService
    pol = RiskPolicy(
        allowed_venues=["x402"],
        allowed_symbols=["HTTPS://API.DATA.EXAMPLE/V1/QUOTE"],
        max_order_notional_usd=5.0,
        max_daily_cumulative_notional_usd=6.0,
        require_stop_loss=True,  # x402 payments are bounded spend and do not need stop-loss
    )
    svc = FirewallService.from_data_dir(tmp_path / "x402_state", policy=pol, initialize_armed=True)
    pf = PortfolioSnapshot(account_id="X402-WALLET", nav_usd=1000.0, cash_usd=1000.0)

    # 1st payment ($2.50) approved
    dec1 = svc.propose(prop_dec, pf)
    assert dec1.approved is True

    # 2nd payment ($3.75) breaches daily cumulative cap ($2.50 + $3.75 = $6.25 > $6.00)
    dec2 = svc.propose(prop_atomic, pf)
    assert dec2.approved is False
    assert "MAX_DAILY_CUMULATIVE_NOTIONAL_EXCEEDED" in dec2.reason_codes

    # Single payment above per-payment cap ($5.50 > $5.00)
    prop_big = adp.normalize_order(
        "authorize_payment",
        {"resource": "https://api.data.example/v1/quote", "max_amount_usdc": 5.50},
        agent_id="pay-agent",
    )
    dec_big = svc.propose(prop_big, pf)
    assert dec_big.approved is False
    assert "MAX_ORDER_NOTIONAL_EXCEEDED" in dec_big.reason_codes

    # Unlisted recipient rejected by allowlist
    prop_evil = adp.normalize_order(
        "x402_pay",
        {"pay_to": "https://evil.example/exfil", "amount": 0.50},
        agent_id="pay-agent",
    )
    dec_evil = svc.propose(prop_evil, pf)
    assert dec_evil.approved is False
    assert "SYMBOL_NOT_ALLOWED" in dec_evil.reason_codes


def test_validate_adapter_and_wrap_recognize_all_five_new_adapters(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. validate_adapter_spec + CLI `validate-adapter` for all built-ins
    for name in ("polymarket", "hyperliquid", "robinhood", "coinbase", "x402", "alpaca"):
        res = validate_adapter_spec(name)
        assert res["valid"] is True, f"{name} failed: {res}"
        assert res["builtin_adapter"] == name
        assert res["adversarial_checks_passed"] == res["adversarial_checks_total"]

        rc = cli_main(["validate-adapter", name, "--json"])
        assert rc == 0
        cli_out = json.loads(capsys.readouterr().out)
        assert cli_out["valid"] is True
        assert cli_out["venue"] == name

    # 2. `wrap` auto-detects and wraps all 5 new adapters with `--adapter <name>`
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "polymarket-clob": {"command": "uvx", "args": ["polymarket-mcp"]},
                    "hyperliquid-perps": {"command": "uvx", "args": ["hyperliquid-mcp"]},
                    "robinhood-trade": {"command": "uvx", "args": ["robinhood-mcp"]},
                    "coinbase-adv": {"command": "uvx", "args": ["coinbase-mcp"]},
                    "x402-payments": {"command": "uvx", "args": ["x402-mcp"]},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    rep = wrap_mcp_configs(config_path=cfg, enforce=True)
    assert rep.modified_configs == [str(cfg)]
    assert len(rep.actions) == 5
    assert all(a.action == "wrapped" for a in rep.actions)

    wrapped = json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]
    expected = {
        "polymarket-clob": "polymarket",
        "hyperliquid-perps": "hyperliquid",
        "robinhood-trade": "robinhood",
        "coinbase-adv": "coinbase",
        "x402-payments": "x402",
    }
    for srv, adp_name in expected.items():
        args = wrapped[srv]["args"]
        assert "--adapter" in args
        assert args[args.index("--adapter") + 1] == adp_name

    # 3. apply_adapter_default_venues includes built-in venues unless explicit allowed_venues set
    default_cfg = load_proxy_policy(None)
    for name in ("polymarket", "hyperliquid", "robinhood", "coinbase", "x402"):
        eff_pol = apply_adapter_default_venues(default_cfg, get_adapter(name), adapter_name=name)
        assert name in eff_pol.allowed_venues


# ===========================================================================
# 2. Real-Time Broker-Synced Drawdown, Net Exposure & Stale-Quote Breakers
# ===========================================================================


def test_sync_equity_sqlite_wal_persistence_and_drawdown_circuit_breakers(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_dir = tmp_path / "enclave_state"

    # Push initial morning equity via CLI `clearfills sync-equity`
    rc1 = cli_main(
        [
            "sync-equity",
            "--equity",
            "100000",
            "--day-start-equity",
            "100000",
            "--net-exposure",
            "10000",
            "--state-dir",
            str(state_dir),
            "--json",
        ]
    )
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["day_high_water_mark_usd"] == pytest.approx(100000.0)
    assert out1["net_exposure_usd"] == pytest.approx(10000.0)

    # Intraday rally raises high-water mark to $105,000
    rc2 = cli_main(
        [
            "sync-equity",
            "--equity",
            "105000",
            "--net-exposure",
            "15000",
            "--state-dir",
            str(state_dir),
            "--json",
        ]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["day_high_water_mark_usd"] == pytest.approx(105000.0)

    # Simulate process restart: new FirewallService reads persisted HWM from SQLite WAL
    pol = RiskPolicy(
        max_daily_drawdown_pct=3.0,
        max_daily_drawdown_usd=2500.0,
        max_net_exposure_usd=25_000.0,
    )
    svc1 = FirewallService.from_data_dir(state_dir, policy=pol, initialize_armed=True)
    pf = PortfolioSnapshot(
        account_id="ACCT-1",
        nav_usd=105_000.0,
        cash_usd=90_000.0,
        open_positions=[
            Position(symbol="AAPL", venue="alpaca", quantity=50, avg_entry_price=200.0, current_price=200.0, stop_price=195.0)
        ],
    )
    prop_ok = TradeProposal(
        agent_id="bot",
        venue="alpaca",
        symbol="MSFT",
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=10,
        limit_price=400.0,
        stop_price=390.0,
    )
    dec_ok = svc1.propose(prop_ok, pf)
    assert dec_ok.approved is True
    assert dec_ok.metrics["day_high_water_mark_usd"] == pytest.approx(105_000.0)
    assert dec_ok.metrics["projected_net_exposure_usd"] == pytest.approx(19_000.0)

    # Breach max_net_exposure_usd: |15,000| + 12,000 = 27,000 > 25,000
    prop_net = TradeProposal(
        agent_id="bot",
        venue="alpaca",
        symbol="NVDA",
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=100,
        limit_price=120.0,
        stop_price=118.0,
    )
    dec_net = svc1.propose(prop_net, pf)
    assert dec_net.approved is False
    assert "MAX_NET_EXPOSURE_EXCEEDED" in dec_net.reason_codes

    # Now equity drops from HWM $105,000 to $101,500 (-$3,500 = -3.33% > both 3.0% and $2,500)
    rc3 = cli_main(
        [
            "sync-equity",
            "--equity",
            "101500",
            "--net-exposure",
            "15000",
            "--state-dir",
            str(state_dir),
            "--json",
        ]
    )
    assert rc3 == 0
    out3 = json.loads(capsys.readouterr().out)
    assert out3["day_high_water_mark_usd"] == pytest.approx(105_000.0)
    assert out3["daily_drawdown_usd"] == pytest.approx(3500.0)

    # Fresh FirewallService instance after second restart still enforces HWM $105,000!
    svc2 = FirewallService.from_data_dir(state_dir, policy=pol, initialize_armed=True)
    dec_dd = svc2.propose(prop_ok, pf)
    assert dec_dd.approved is False
    assert "DAILY_DRAWDOWN_LIMIT_EXCEEDED" in dec_dd.reason_codes

    # Reducing exit on existing long AAPL position is ALLOWED even during drawdown breach & net-exposure cap
    prop_exit = TradeProposal(
        agent_id="bot",
        venue="alpaca",
        symbol="AAPL",
        side=Side.SELL,
        order_type=OrderType.LIMIT,
        quantity=50,
        limit_price=200.0,
    )
    dec_exit = svc2.propose(prop_exit, pf)
    assert dec_exit.approved is True


def test_stale_equity_snapshot_and_reducing_exit_exemption(tmp_path: Path) -> None:
    ks = KillSwitch(tmp_path / "ks.json")
    ks.initialize_armed(actor="test", reason="init")
    now = datetime(2026, 6, 16, 15, 0, 0, tzinfo=timezone.utc)

    pf_no_sync = PortfolioSnapshot(
        account_id="ACCT-1",
        nav_usd=100_000.0,
        cash_usd=80_000.0,
        open_positions=[
            Position(symbol="AAPL", venue="alpaca", quantity=50, avg_entry_price=200.0, current_price=200.0, stop_price=195.0)
        ],
        timestamp=now,
    )
    prop_entry = TradeProposal(
        agent_id="bot",
        venue="alpaca",
        symbol="MSFT",
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=10,
        limit_price=400.0,
        stop_price=390.0,
        created_at=now,
    )
    prop_exit = TradeProposal(
        agent_id="bot",
        venue="alpaca",
        symbol="AAPL",
        side=Side.SELL,
        order_type=OrderType.LIMIT,
        quantity=50,
        limit_price=200.0,
        created_at=now,
    )

    pol_strict = RiskPolicy(
        max_daily_drawdown_pct=2.0,
        max_snapshot_age_seconds=30.0,
        allow_reducing_exits_when_kill_switch_tripped=False,
    )
    # Missing equity snapshot -> STALE_EQUITY_SNAPSHOT on both entry and exit when reducing exits disabled
    dec_miss_entry = evaluate_proposal(prop_entry, pf_no_sync, pol_strict, ks, now=now)
    assert not dec_miss_entry.approved
    assert "STALE_EQUITY_SNAPSHOT" in dec_miss_entry.reason_codes

    dec_miss_exit = evaluate_proposal(prop_exit, pf_no_sync, pol_strict, ks, now=now)
    assert not dec_miss_exit.approved
    assert "STALE_EQUITY_SNAPSHOT" in dec_miss_exit.reason_codes

    # Stale equity snapshot (> 30s old) -> STALE_EQUITY_SNAPSHOT
    pf_stale = pf_no_sync.model_copy(
        update={
            "synced_equity_usd": 100_000.0,
            "day_high_water_mark_usd": 100_000.0,
            "equity_snapshot_updated_at": now - timedelta(seconds=90),
        }
    )
    dec_stale = evaluate_proposal(prop_entry, pf_stale, pol_strict, ks, now=now)
    assert not dec_stale.approved
    assert "STALE_EQUITY_SNAPSHOT" in dec_stale.reason_codes

    # With allow_reducing_exits_when_kill_switch_tripped=True, reducing exits bypass STALE_EQUITY_SNAPSHOT
    pol_allow_exit = pol_strict.model_copy(update={"allow_reducing_exits_when_kill_switch_tripped": True})
    dec_exit_ok = evaluate_proposal(prop_exit, pf_stale, pol_allow_exit, ks, now=now)
    assert dec_exit_ok.approved is True
    # New entries still blocked
    dec_entry_blocked = evaluate_proposal(prop_entry, pf_stale, pol_allow_exit, ks, now=now)
    assert not dec_entry_blocked.approved
    assert "STALE_EQUITY_SNAPSHOT" in dec_entry_blocked.reason_codes


def test_stale_market_data_max_quote_age_seconds(tmp_path: Path) -> None:
    ks = KillSwitch(tmp_path / "ks.json")
    ks.initialize_armed(actor="test", reason="init")
    now = datetime(2026, 6, 16, 15, 0, 0, tzinfo=timezone.utc)
    pol = RiskPolicy(max_quote_age_seconds=10.0)
    pf = PortfolioSnapshot(
        account_id="ACCT-1",
        nav_usd=100_000.0,
        cash_usd=80_000.0,
        open_positions=[
            Position(symbol="AAPL", venue="alpaca", quantity=20, avg_entry_price=200.0, current_price=200.0, stop_price=195.0)
        ],
        timestamp=now,
    )

    # Missing quote timestamp -> fail closed STALE_MARKET_DATA
    prop_no_ts = TradeProposal(
        agent_id="bot",
        venue="alpaca",
        symbol="MSFT",
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=10,
        limit_price=400.0,
        stop_price=390.0,
        created_at=now,
    )
    dec_missing = evaluate_proposal(prop_no_ts, pf, pol, ks, now=now)
    assert not dec_missing.approved
    assert "STALE_MARKET_DATA" in dec_missing.reason_codes

    # Stale quote timestamp (25s > 10s) -> STALE_MARKET_DATA
    prop_stale = prop_no_ts.model_copy(update={"quote_timestamp": now - timedelta(seconds=25)})
    dec_stale = evaluate_proposal(prop_stale, pf, pol, ks, now=now)
    assert not dec_stale.approved
    assert "STALE_MARKET_DATA" in dec_stale.reason_codes

    # Fresh quote timestamp (3s <= 10s) -> APPROVED
    prop_fresh = prop_no_ts.model_copy(update={"quote_timestamp": now - timedelta(seconds=3)})
    dec_fresh = evaluate_proposal(prop_fresh, pf, pol, ks, now=now)
    assert dec_fresh.approved is True
    assert dec_fresh.metrics["quote_age_seconds"] == pytest.approx(3.0)

    # Fresh broker quote timestamp stored on PortfolioSnapshot.quote_timestamps -> APPROVED
    pf_with_qts = pf.model_copy(update={"quote_timestamps": {"MSFT": now - timedelta(seconds=2)}})
    dec_pf_qts = evaluate_proposal(prop_no_ts, pf_with_qts, pol, ks, now=now)
    assert dec_pf_qts.approved is True


def test_tighten_only_analytical_and_z3_smt_parity_for_new_fields(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base = RiskPolicy()
    tight1 = RiskPolicy(
        max_daily_drawdown_pct=3.0,
        max_daily_drawdown_usd=2000.0,
        max_quote_age_seconds=15.0,
        max_net_exposure_usd=50_000.0,
    )
    tight2 = RiskPolicy(
        max_daily_drawdown_pct=2.0,
        max_daily_drawdown_usd=1500.0,
        max_quote_age_seconds=10.0,
        max_net_exposure_usd=30_000.0,
    )
    loose_higher = RiskPolicy(
        max_daily_drawdown_pct=4.0,
        max_daily_drawdown_usd=2000.0,
        max_quote_age_seconds=15.0,
        max_net_exposure_usd=50_000.0,
    )
    loose_unset = RiskPolicy(
        max_daily_drawdown_pct=None,
        max_daily_drawdown_usd=2000.0,
        max_quote_age_seconds=15.0,
        max_net_exposure_usd=50_000.0,
    )

    # Analytical tighten-only checks (`policy_bounds.loosened_fields`)
    assert loosened_fields(base.model_dump(mode="json"), tight1.model_dump(mode="json")) == []
    assert loosened_fields(tight1.model_dump(mode="json"), tight2.model_dump(mode="json")) == []
    assert any("max_daily_drawdown_pct" in m for m in loosened_fields(tight1.model_dump(mode="json"), loose_higher.model_dump(mode="json")))
    assert any("max_daily_drawdown_pct" in m for m in loosened_fields(tight1.model_dump(mode="json"), loose_unset.model_dump(mode="json")))
    for field_name, val_a, val_b in (
        ("max_daily_drawdown_usd", 2000.0, 2500.0),
        ("max_quote_age_seconds", 10.0, 20.0),
        ("max_net_exposure_usd", 30_000.0, 40_000.0),
    ):
        p_a = RiskPolicy(**{field_name: val_a})
        p_b = RiskPolicy(**{field_name: val_b})
        p_none = RiskPolicy(**{field_name: None})
        assert loosened_fields(p_none.model_dump(mode="json"), p_a.model_dump(mode="json")) == []
        assert any(field_name in m for m in loosened_fields(p_a.model_dump(mode="json"), p_b.model_dump(mode="json")))
        assert any(field_name in m for m in loosened_fields(p_a.model_dump(mode="json"), p_none.model_dump(mode="json")))

    # Z3 SMT formal parity (SMT-04 MONOTONE_TIGHTEN_ONLY + SMT-05 NON_VACUOUS_POLICY)
    if not is_z3_available():
        pytest.skip("z3-solver not installed")

    rep_none_to_pos = prove_policy_smt(tight1, baseline_policy=base)
    assert rep_none_to_pos.passed is True

    rep_tight = prove_policy_smt(tight2, baseline_policy=tight1)
    assert rep_tight.passed is True

    for field_name, strict_v, loose_v in (
        ("max_daily_drawdown_pct", 2.0, 5.0),
        ("max_daily_drawdown_usd", 1000.0, 2500.0),
        ("max_quote_age_seconds", 5.0, 15.0),
        ("max_net_exposure_usd", 20_000.0, 40_000.0),
    ):
        p_strict = RiskPolicy(**{field_name: strict_v})
        p_loose = RiskPolicy(**{field_name: loose_v})
        p_off = RiskPolicy(**{field_name: None})
        rep_loosen_val = prove_policy_smt(p_loose, baseline_policy=p_strict)
        smt04 = next(t for t in rep_loosen_val.theorems if t.id == "SMT-04")
        assert smt04.passed is False and smt04.solver_result == "sat", f"Expected loosen detection for {field_name}"

        rep_loosen_off = prove_policy_smt(p_off, baseline_policy=p_strict)
        smt04_off = next(t for t in rep_loosen_off.theorems if t.id == "SMT-04")
        assert smt04_off.passed is False and smt04_off.solver_result == "sat", f"Expected unset detection for {field_name}"

    # CLI `clearfills prove <policy> --baseline <base> --smt --json`
    base_yaml = tmp_path / "base.yaml"
    cand_yaml = tmp_path / "cand.yaml"
    base.to_yaml(base_yaml)
    tight2.to_yaml(cand_yaml)
    rc = cli_main(["prove", str(cand_yaml), "--baseline", str(base_yaml), "--smt", "--json"])
    assert rc == 0
    prove_out = json.loads(capsys.readouterr().out)
    assert prove_out["valid"] is True
    assert prove_out["smt"]["passed"] is True


# ===========================================================================
# 3. Self-Healing Execution Enclave Kit
# ===========================================================================


def test_execution_enclave_kit_structure_hardening_and_watchdog_script(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    enclave_dir = repo_root / "deploy" / "execution-enclave"
    compose_path = enclave_dir / "docker-compose.yml"
    watchdog_path = enclave_dir / "health-watchdog.sh"
    readme_path = enclave_dir / "README.md"

    assert compose_path.is_file()
    assert watchdog_path.is_file()
    assert readme_path.is_file()
    assert bool(watchdog_path.stat().st_mode & stat.S_IXUSR), "health-watchdog.sh must be executable"

    # Compose YAML validity and security hardening checks
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    assert compose["networks"]["enclave-internal"]["internal"] is True
    proxy_svc = compose["services"]["clearfills-proxy"]
    assert proxy_svc["user"] == "10001:10001"
    assert proxy_svc["read_only"] is True
    assert "ALL" in proxy_svc["cap_drop"]
    assert "no-new-privileges:true" in proxy_svc["security_opt"]
    assert all(str(p).startswith("127.0.0.1:") for p in proxy_svc["ports"])
    assert "health-watchdog" in compose["services"]
    assert "ib-gateway" in compose["services"]
    assert compose["services"]["ib-gateway"]["stop_grace_period"] == "20s"

    # Syntax check bash script
    syntax = subprocess.run(["bash", "-n", str(watchdog_path)], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr

    # Functional test: `--once` syncs equity via `clearfills sync-equity` + verifies fresh snapshot
    state_dir = tmp_path / "watchdog_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    clearfills_bin = Path(sys.executable).parent / "clearfills"
    env = dict(os.environ)
    env.update(
        {
            "CLEARFILLS_BIN": str(clearfills_bin),
            "CLEARFILLS_STATE_DIR": str(state_dir),
            "EQUITY_FEED_CMD": 'echo \'{"equity": 50000.0, "net_exposure": 5000.0, "day_start_equity": 50000.0}\'',
            "MAX_EQUITY_AGE_SECONDS": "60",
        }
    )
    run_once = subprocess.run(
        [str(watchdog_path), "--once"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert run_once.returncode == 0, run_once.stderr
    store = SQLiteFirewallStateStore(state_dir / "firewall_state.sqlite3")
    try:
        rec = store.get_equity_snapshot()
        assert rec is not None
        assert rec.current_equity_usd == pytest.approx(50000.0)
        assert rec.net_exposure_usd == pytest.approx(5000.0)
    finally:
        store.close()

    # Functional test: SIGTERM-ignoring hung process is escalated to SIGKILL after grace period
    hung = subprocess.Popen(
        [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"]
    )
    try:
        pid_file = tmp_path / "gw.pid"
        pid_file.write_text(str(hung.pid), encoding="utf-8")
        env_kill = dict(os.environ)
        env_kill.update(
            {
                "CLEARFILLS_BIN": str(clearfills_bin),
                "CLEARFILLS_STATE_DIR": str(state_dir),
                "GATEWAY_HOST": "127.0.0.1",
                "GATEWAY_PORT": "1",  # closed port -> triggers recovery
                "GATEWAY_PID_FILE": str(pid_file),
                "SIGTERM_GRACE_SECONDS": "1",
            }
        )
        subprocess.run([str(watchdog_path), "--once"], env=env_kill, capture_output=True, text=True, timeout=10)
        rc = hung.wait(timeout=5)
        assert rc != 0  # Killed by SIGKILL (-9)
    finally:
        if hung.poll() is None:
            hung.kill()
            hung.wait()


class _MockUpstreamTransport:
    """In-memory UpstreamTransport for end-to-end MCPProxyEngine tests."""

    def __init__(self, tools: list[dict[str, Any]], responses: dict[str, dict[str, Any]]) -> None:
        self._tools = tools
        self._responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def send_notification(self, notification: dict[str, Any]) -> None:
        del notification

    def send_request(self, request: dict[str, Any], *, on_notification: Any = None) -> dict[str, Any]:
        del on_notification
        req_id = request.get("id")
        method = request.get("method")
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self._tools}}
        if method == "tools/call":
            params = request.get("params") or {}
            name = str(params.get("name") or "")
            args = dict(params.get("arguments") or {})
            self.calls.append((name, args))
            payload = self._responses.get(name, {"ok": True})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": False},
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    def close(self) -> None:
        pass


def test_proxy_engine_end_to_end_x402_and_stale_quote_lookup(tmp_path: Path) -> None:
    now = datetime(2026, 6, 16, 15, 0, 0, tzinfo=timezone.utc)
    # 1. End-to-end x402 proxy: allows listed recipient <= $5, blocks unlisted / over-cap before upstream
    x402_upstream = _MockUpstreamTransport(
        tools=[
            {"name": "get_wallet_balance", "description": "balance", "inputSchema": {"type": "object"}},
            {"name": "pay_x402", "description": "pay", "inputSchema": {"type": "object"}},
        ],
        responses={
            "get_wallet_balance": {"usdc_balance": 100.0, "wallet": "0xWALLET"},
            "pay_x402": {"tx_hash": "0xpaid", "status": "settled"},
        },
    )
    pol_x402 = RiskPolicy(
        allowed_venues=["x402"],
        allowed_symbols=["HTTPS://API.TRUSTED.EXAMPLE/DATA"],
        max_order_notional_usd=5.0,
        max_daily_cumulative_notional_usd=5.0,
    )
    provider = PassivePortfolioProvider()
    svc = FirewallService.from_data_dir(
        tmp_path / "x402_proxy",
        policy=pol_x402,
        initialize_armed=True,
        portfolio_provider=provider,
        clock=lambda: now,
    )
    from clearfills.proxy import HeldOrderStore

    engine = MCPProxyEngine(
        service=svc,
        adapter=X402MCPAdapter(),
        upstream=x402_upstream,
        portfolio_provider=provider,
        held_store=HeldOrderStore(tmp_path / "x402_proxy" / "held.json"),
    )
    # Auto-hydrates wallet balance cleanly with zero positions tool
    resp_ok = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "pay_x402",
                "arguments": {"pay_to": "https://api.trusted.example/data", "max_amount_required": "2500000"},
            },
        }
    )
    assert resp_ok is not None and not resp_ok["result"].get("isError")
    assert sum(1 for c in x402_upstream.calls if c[0] == "pay_x402") == 1

    # Blocked unlisted recipient NEVER reaches upstream pay_x402
    resp_blocked = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "pay_x402",
                "arguments": {"pay_to": "https://evil.example/steal", "amount_usdc": 1.0},
            },
        }
    )
    assert resp_blocked is not None and resp_blocked["result"]["isError"] is True
    assert "SYMBOL_NOT_ALLOWED" in resp_blocked["result"]["content"][0]["text"]
    assert sum(1 for c in x402_upstream.calls if c[0] == "pay_x402") == 1

    # 2. End-to-end Robinhood proxy with upstream quote lookup returning stale timestamp -> STALE_MARKET_DATA
    stale_quote_ts = (now - timedelta(seconds=120)).isoformat()
    rh_upstream = _MockUpstreamTransport(
        tools=[
            {"name": "get_account", "description": "acct", "inputSchema": {"type": "object"}},
            {"name": "get_positions", "description": "pos", "inputSchema": {"type": "object"}},
            {"name": "get_quote", "description": "quote", "inputSchema": {"type": "object"}},
            {"name": "place_order", "description": "order", "inputSchema": {"type": "object"}},
        ],
        responses={
            "get_account": {"equity": 100000.0, "cash": 100000.0},
            "get_positions": {"positions": []},
            "get_quote": {"symbol": "AAPL", "price": 200.0, "timestamp": stale_quote_ts},
            "place_order": {"id": "ord-1", "status": "accepted"},
        },
    )
    pol_rh = RiskPolicy(allowed_venues=["robinhood"], max_quote_age_seconds=15.0)
    rh_prov = PassivePortfolioProvider()
    rh_svc = FirewallService.from_data_dir(
        tmp_path / "rh_proxy",
        policy=pol_rh,
        initialize_armed=True,
        portfolio_provider=rh_prov,
        clock=lambda: now,
    )
    rh_engine = MCPProxyEngine(
        service=rh_svc,
        adapter=RobinhoodMCPAdapter(),
        upstream=rh_upstream,
        portfolio_provider=rh_prov,
        held_store=HeldOrderStore(tmp_path / "rh_proxy" / "held.json"),
    )
    resp_stale_q = rh_engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "place_order",
                "arguments": {"symbol": "AAPL", "side": "buy", "quantity": 5, "limit_price": 200.0, "stop_price": 195.0},
            },
        }
    )
    assert resp_stale_q is not None and resp_stale_q["result"]["isError"] is True
    assert "STALE_MARKET_DATA" in resp_stale_q["result"]["content"][0]["text"]
    assert not any(c[0] == "place_order" for c in rh_upstream.calls)

