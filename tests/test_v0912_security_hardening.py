"""Adversarial regression tests for ClearFills v0.9.12 security & soundness hardening."""

from __future__ import annotations

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import pytest
import yaml
from pydantic import ValidationError

from clearfills import (
    AuditLedger,
    FirewallService,
    KillSwitch,
    OrderType,
    PortfolioSnapshot,
    RiskPolicy,
    Side,
    TradeProposal,
    VenueType,
    evaluate_proposal,
)
from clearfills.cli import main as cli_main
from clearfills.proxy import (
    DEFAULT_CLOUD_API_URL,
    AlpacaMCPAdapter,
    ConfigMCPAdapter,
    HeldOrderStore,
    MCPProxyEngine,
    OrderNormalizationError,
    PassivePortfolioProvider,
    SubprocessMCPClient,
    build_proxy_report,
    default_proxy_state_dir,
    wrap_mcp_configs,
)
from clearfills.schema_tools import validate_adapter_spec, validate_and_prove_policy
from clearfills_firewall import (
    PortfolioSnapshot as FirewallPortfolio,
    Position,
    RiskFirewall,
    evaluate_policy_z3_ground,
    prove_policy_smt,
)
from clearfills_firewall.models import contract_multiplier_for, futures_multiplier_for, is_occ_option_symbol


def _now() -> datetime:
    return datetime(2026, 6, 16, 14, 30, tzinfo=timezone.utc)  # Tue 10:30 ET


def test_non_finite_values_rejected_and_sell_marketable_limit_and_market_un_deadlocked(
    tmp_path: Path,
) -> None:
    # 1. Non-finite floats (+Inf, -Inf, NaN) always fail Pydantic validation
    for bad in (float("inf"), float("-inf"), float("nan")):
        with pytest.raises(ValidationError):
            TradeProposal(
                agent_id="a",
                venue="ibkr",
                symbol="NVDA",
                side=Side.BUY,
                order_type=OrderType.LIMIT,
                quantity=bad,
                limit_price=100.0,
            )
        with pytest.raises(ValidationError):
            TradeProposal(
                agent_id="a",
                venue="ibkr",
                symbol="NVDA",
                side=Side.BUY,
                order_type=OrderType.LIMIT,
                quantity=10.0,
                limit_price=bad,
            )
        with pytest.raises(ValidationError):
            PortfolioSnapshot(account_id="acc", nav_usd=bad, cash_usd=100_000.0)
        with pytest.raises(ValidationError):
            PortfolioSnapshot(
                account_id="acc",
                nav_usd=100_000.0,
                cash_usd=100_000.0,
                reference_prices={"NVDA": bad},
            )

    # 2. Marketable SELL limit @ $0.01 when ref_price=$135 values notional at $135,000 + rejects deviation
    ks = KillSwitch(tmp_path / "ks.json")
    ks.initialize_armed(actor="test")
    policy = RiskPolicy(
        max_order_notional_usd=50_000.0,
        max_position_concentration_pct=100.0,
        max_daily_cumulative_notional_usd=500_000.0,
        allow_shorting=True,
        require_stop_loss=False,
        max_marketable_deviation_bps=500.0,
    )
    pf = PortfolioSnapshot(
        account_id="ACC",
        nav_usd=1_000_000.0,
        cash_usd=500_000.0,
        open_positions=[
            Position(symbol="NVDA", venue="ibkr", quantity=2000.0, avg_entry_price=100.0, current_price=135.0)
        ],
        reference_prices={"NVDA": 135.0},
        timestamp=_now(),
    )
    spoof_sell = TradeProposal(
        agent_id="attacker",
        venue="ibkr",
        symbol="NVDA",
        side=Side.SELL,
        order_type=OrderType.LIMIT,
        quantity=1000.0,
        limit_price=0.01,
        created_at=_now(),
    )
    dec_sell = evaluate_proposal(spoof_sell, pf, policy, ks, now=_now())
    assert dec_sell.approved is False
    assert "MAX_ORDER_NOTIONAL_EXCEEDED" in dec_sell.reason_codes
    assert "MARKETABLE_LIMIT_PRICE_DEVIATION" in dec_sell.reason_codes
    assert dec_sell.metrics["order_notional_usd"] == pytest.approx(135_000.0)

    # Marketable BUY @ $200 when ref_price=$135 -> MARKETABLE_LIMIT_PRICE_DEVIATION
    spoof_buy = TradeProposal(
        agent_id="attacker",
        venue="ibkr",
        symbol="NVDA",
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=10.0,
        limit_price=200.0,
        created_at=_now(),
    )
    dec_buy = evaluate_proposal(spoof_buy, pf, policy, ks, now=_now())
    assert dec_buy.approved is False
    assert "MARKETABLE_LIMIT_PRICE_DEVIATION" in dec_buy.reason_codes

    # 3. MARKET order with allow_market_orders=True works cleanly through MCPProxyEngine via quote hydration
    class _QuoteUpstream:
        def __init__(self) -> None:
            self.forwarded: list[dict[str, Any]] = []

        def send_notification(self, notification: dict[str, Any]) -> None:
            del notification

        def close(self) -> None:
            return None

        def send_request(
            self,
            request: dict[str, Any],
            *,
            on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
        ) -> dict[str, Any]:
            del on_notification
            req_id = request.get("id")
            method = request.get("method")
            params = request.get("params") or {}
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock", "version": "1.0"},
                    },
                }
            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "get_account_info", "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "get_all_positions", "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "get_stock_quote", "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}}}},
                            {"name": "place_stock_order", "inputSchema": {"type": "object", "properties": {}}},
                        ]
                    },
                }
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "get_account_info":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"equity": "1000000", "cash": "500000"})}]}}
            if name == "get_all_positions":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "[]"}]}}
            if name == "get_stock_quote":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"symbol": args["symbol"], "price": 135.0})}]}}
            if name == "place_stock_order":
                self.forwarded.append(args)
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"id": "ord_mkt_ok", "status": "accepted"})}]}}
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown"}}

    up = _QuoteUpstream()
    prov = PassivePortfolioProvider()
    svc = FirewallService.from_data_dir(
        tmp_path / "mkt_proxy",
        policy=RiskPolicy(allow_market_orders=True, require_stop_loss=False),
        initialize_armed=True,
        portfolio_provider=prov,
    )
    engine = MCPProxyEngine(
        service=svc,
        adapter=AlpacaMCPAdapter(),
        upstream=up,
        portfolio_provider=prov,
        held_store=HeldOrderStore(tmp_path / "mkt_proxy" / "held.json"),
        confirm_above_usd=None,
        auto_hydrate=True,
    )
    resp = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "place_stock_order", "arguments": {"symbol": "NVDA", "side": "buy", "qty": 100, "type": "market"}},
        }
    )
    assert resp is not None and not resp["result"].get("isError")
    assert len(up.forwarded) == 1
    meta = resp["result"]["_meta"]["clearfills"]
    assert meta["status"] == "APPROVED_AND_FORWARDED"
    assert meta["latency_ms"] >= 0.0
    assert meta["eval_latency_ms"] >= 0.0


def test_z3_smt_04_veto_to_hold_downgrade_case_parity_and_smt06(tmp_path: Path) -> None:
    pytest.importorskip("z3")

    base = RiskPolicy(
        composable_rules=[
            {
                "id": "veto-tsla",
                "when": {"field": "order.symbol", "op": "==", "value": "TSLA"},
                "action": "VETO",
                "reason_code": "TSLA_VETO",
            }
        ]
    )
    downgraded = RiskPolicy(
        composable_rules=[
            {
                "id": "hold-tsla",
                "when": {"field": "order.symbol", "op": "==", "value": "TSLA"},
                "action": "HOLD_FOR_APPROVAL",
                "reason_code": "TSLA_HOLD",
            }
        ]
    )
    smt_rep = prove_policy_smt(downgraded, baseline_policy=base)
    by_id = {t.id: t for t in smt_rep.theorems}
    assert by_id["SMT-04"].passed is False
    assert by_id["SMT-04"].solver_result == "sat"
    assert by_id["SMT-04"].counterexample is not None
    assert by_id["SMT-04"].counterexample["order"]["symbol"] == "TSLA"

    prove_res = validate_and_prove_policy(
        downgraded.model_dump(mode="json"),
        baseline_policy=base.model_dump(mode="json"),
        smt=True,
    )
    assert prove_res["valid"] is False
    assert prove_res["tighten_only"] is False

    # Case-insensitive string parity between Python & Z3 ("etf" vs "ETF")
    etf_policy = RiskPolicy(
        require_stop_loss=False,
        composable_rules=[
            {
                "id": "veto-etf",
                "when": {"field": "order.asset_class", "op": "eq", "value": "ETF"},
                "action": "VETO",
                "reason_code": "NO_ETF",
            }
        ],
    )
    prop = TradeProposal(
        agent_id="a",
        venue="ibkr",
        symbol="QQQ",
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=10.0,
        limit_price=100.0,
        stop_price=95.0,
        asset_class="  etf ",
        created_at=_now(),
    )
    pf = PortfolioSnapshot(account_id="ACC", nav_usd=1_000_000.0, cash_usd=1_000_000.0, timestamp=_now())
    ks_etf = KillSwitch(tmp_path / "ks_etf.json")
    ks_etf.initialize_armed(actor="test")
    py_dec = evaluate_proposal(prop, pf, etf_policy, ks_etf, now=_now())
    z3_verdict = evaluate_policy_z3_ground(prop, pf, etf_policy)
    assert py_dec.approved is False
    assert "NO_ETF" in py_dec.reason_codes
    assert z3_verdict == "VETO"

    # SMT-06 theorem present and passing
    assert "SMT-06" in by_id
    assert by_id["SMT-06"].passed is True


def test_kalshi_no_price_scale_occ_100x_futures_ibkr_stp_and_alpaca_oto(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    kalshi_path = repo_root / "examples" / "adapters" / "kalshi_mcp.yaml"
    alpaca_path = repo_root / "examples" / "adapters" / "alpaca_mcp.yaml"
    ibkr_path = repo_root / "examples" / "adapters" / "ibkr_hosted_mcp.yaml"
    rh_path = repo_root / "examples" / "adapters" / "robinhood_mcp.yaml"

    for p in (kalshi_path, alpaca_path, ibkr_path, rh_path):
        vres = validate_adapter_spec(p)
        assert vres["valid"] is True, f"{p.name}: {vres}"
        assert vres["adversarial_checks_passed"] == vres["adversarial_checks_total"], p.name

    # 1. Kalshi side='no' resolves no_price (not yes_price) + account/position cents scaling
    kalshi = ConfigMCPAdapter.from_yaml(kalshi_path)
    p_no = kalshi.normalize_order(
        "create_order",
        {"ticker": "KXFED-26DEC", "side": "no", "action": "buy", "count": 100, "type": "limit", "yes_price": 1, "no_price": 99},
        agent_id="mcp:kalshi",
    )
    assert p_no.limit_price == pytest.approx(0.99)
    assert p_no.quantity == pytest.approx(100.0)
    with pytest.raises(OrderNormalizationError) as exc_miss_no:
        kalshi.normalize_order(
            "create_order",
            {"ticker": "KXFED-26DEC", "side": "no", "action": "buy", "count": 100, "type": "limit", "yes_price": 1},
            agent_id="mcp:kalshi",
        )
    assert exc_miss_no.value.code == "MISSING_REFERENCE_PRICE"

    acct_snap = kalshi.parse_account_response(
        "get_balance",
        {"content": [{"type": "text", "text": json.dumps({"portfolio_value": 100000, "balance": 75000})}]},
        None,
        now=_now(),
    )
    assert acct_snap is not None
    assert acct_snap.nav_usd == pytest.approx(1000.0)
    assert acct_snap.cash_usd == pytest.approx(750.0)

    kalshi_pos = kalshi.parse_positions_response(
        "get_positions",
        {"content": [{"type": "text", "text": json.dumps({"market_positions": [{"ticker": "KXFED-26DEC", "position": 100, "market_exposure": 9900}]})}]},
        acct_snap,
        now=_now(),
    )
    assert kalshi_pos is not None and len(kalshi_pos) == 1
    assert kalshi_pos[0].quantity == pytest.approx(100.0)
    assert kalshi_pos[0].current_price == pytest.approx(0.99)

    # 2. OCC 100x options across AlpacaMCPAdapter & ConfigMCPAdapter + Futures multipliers
    assert is_occ_option_symbol("AAPL260116C00220000") is True
    assert futures_multiplier_for("ESH6") == 50.0
    assert contract_multiplier_for("NQZ6", VenueType.FUTURES) == 20.0

    alpaca = AlpacaMCPAdapter()
    occ_prop = alpaca.normalize_order(
        "place_order",
        {
            "symbol": "AAPL260116C00220000",
            "side": "buy",
            "qty": 120,
            "type": "limit",
            "limit_price": 5.0,
            "order_class": "bracket",
            "stop_loss": {"stop_price": 3.0},
        },
        agent_id="mcp:occ",
    )
    assert occ_prop.venue_type == VenueType.OPTIONS
    assert occ_prop.contract_multiplier == 100.0
    ks = KillSwitch(tmp_path / "ks_occ.json")
    ks.initialize_armed(actor="test")
    dec_occ = evaluate_proposal(
        occ_prop,
        PortfolioSnapshot(account_id="ACC", nav_usd=1_000_000.0, cash_usd=1_000_000.0, timestamp=_now()),
        RiskPolicy(),
        ks,
        now=_now(),
    )
    assert dec_occ.approved is False
    assert "MAX_ORDER_NOTIONAL_EXCEEDED" in dec_occ.reason_codes
    assert dec_occ.metrics["order_notional_usd"] == pytest.approx(60_000.0)

    ibkr = ConfigMCPAdapter.from_yaml(ibkr_path)
    ibkr_occ = ibkr.normalize_order(
        "place_order",
        {"ticker": "AAPL260116C00220000", "action": "BUY", "totalQuantity": 2, "orderType": "LMT", "lmtPrice": 5.0, "auxPrice": 3.0},
        agent_id="mcp:ibkr",
    )
    assert ibkr_occ.venue_type == VenueType.OPTIONS
    assert ibkr_occ.contract_multiplier == 100.0

    # 3. IBKR camelCase orderType: "STP" protective stop cancel blocked
    cancel_ok, cancel_code, _cancel_msg = ibkr.inspect_order_for_cancel(
        "42",
        {"content": [{"type": "text", "text": json.dumps({"orderId": "42", "orderType": "STP", "status": "Submitted"})}]},
    )
    assert cancel_ok is False
    assert cancel_code == "PROTECTIVE_STOP_CANCEL_BLOCKED"

    # 4. Alpaca order_class="oto" with nested stop_loss allowed vs simple/flat rejected
    pol = RiskPolicy()
    oto_prop = alpaca.normalize_order(
        "place_stock_order",
        {
            "symbol": "NVDA",
            "side": "buy",
            "qty": 10,
            "type": "limit",
            "limit_price": 135.0,
            "order_class": "oto",
            "stop_loss": {"stop_price": 130.0},
        },
        agent_id="mcp:oto",
        policy=pol,
    )
    assert oto_prop.stop_price == pytest.approx(130.0)
    with pytest.raises(OrderNormalizationError) as exc_flat:
        alpaca.normalize_order(
            "place_stock_order",
            {"symbol": "NVDA", "side": "buy", "qty": 10, "type": "limit", "limit_price": 135.0, "stop_price": 130.0},
            agent_id="mcp:oto",
            policy=pol,
        )
    assert exc_flat.value.code == "UNBRACKETED_STOP_LOSS"

    alpaca_cfg = ConfigMCPAdapter.from_yaml(alpaca_path)
    with pytest.raises(OrderNormalizationError) as exc_cfg_flat:
        alpaca_cfg.normalize_order(
            "place_stock_order",
            {
                "symbol": "NVDA",
                "side": "buy",
                "quantity": 10,
                "order_type": "limit",
                "limit_price": 135.0,
                "order_class": "simple",
                "stop_loss": {"stop_price": 130.0},
            },
            agent_id="mcp:oto_cfg",
            policy=pol,
        )
    assert exc_cfg_flat.value.code == "UNBRACKETED_STOP_LOSS"


def test_sqlite_wal_restart_persistence_concurrency_open_orders_and_shared_wrap(tmp_path: Path) -> None:
    state_dir = tmp_path / "wal_state"
    now = _now()
    policy = RiskPolicy(
        max_order_notional_usd=10_000.0,
        max_daily_cumulative_notional_usd=10_000.0,
        max_orders_per_minute=2,
        require_stop_loss=False,
    )
    pf = PortfolioSnapshot(account_id="ACC", nav_usd=1_000_000.0, cash_usd=1_000_000.0, timestamp=now)

    # 1. Process 1 approves $6k; Process 2 reloads from same SQLite WAL state_dir -> blocked by daily cumulative cap!
    svc1 = FirewallService.from_data_dir(state_dir, policy=policy, initialize_armed=True, clock=lambda: now)
    p1 = TradeProposal(
        agent_id="a",
        venue="ibkr",
        symbol="AAPL",
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=60.0,
        limit_price=100.0,
        created_at=now,
    )
    d1 = svc1.propose(p1, pf)
    assert d1.approved is True
    assert (state_dir / "firewall_state.sqlite3").exists()

    svc2 = FirewallService.from_data_dir(state_dir, policy=policy, initialize_armed=True, clock=lambda: now)
    p2 = p1.model_copy(update={"proposal_id": "prop_second", "quantity": 50.0})
    d2 = svc2.propose(p2, pf)
    assert d2.approved is False
    assert "MAX_DAILY_CUMULATIVE_NOTIONAL_EXCEEDED" in d2.reason_codes

    # Held reservation persists across reload too
    res_dir = tmp_path / "res_state"
    ks_res = KillSwitch(res_dir / "ks.json")
    ks_res.initialize_armed(actor="test")
    fw1 = RiskFirewall(policy=policy, kill_switch=ks_res, state_dir=res_dir)
    fw1.reserve_order(reservation_id="hold_1", proposal=p1, status="HOLD_FOR_APPROVAL", now=now)
    fw2 = RiskFirewall(policy=policy, kill_switch=ks_res, state_dir=res_dir)
    d_res = fw2.evaluate_proposal(p2, pf, now=now)
    assert d_res.approved is False
    assert "MAX_DAILY_CUMULATIVE_NOTIONAL_EXCEEDED" in d_res.reason_codes

    # 2. Concurrency race test: 8 threads race for $3k each under a $10k daily cap -> at most 3 approve!
    race_dir = tmp_path / "race_state"
    race_policy = RiskPolicy(
        max_order_notional_usd=10_000.0,
        max_daily_cumulative_notional_usd=10_000.0,
        max_orders_per_minute=100,
        require_stop_loss=False,
    )
    race_svc = FirewallService.from_data_dir(race_dir, policy=race_policy, initialize_armed=True, clock=lambda: now)

    def _submit(i: int) -> bool:
        prop = TradeProposal(
            agent_id="racer",
            venue="ibkr",
            symbol=f"SYM{i}",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=30.0,
            limit_price=100.0,
            created_at=now,
        )
        return bool(race_svc.propose(prop, pf).approved)

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_submit, range(8)))
    assert sum(1 for ok in outcomes if ok) == 3

    # 3. MCPProxyEngine open-order hydration blocks stacking while ignoring protective SELL STOP orders
    class _OpenOrdersUpstream:
        def __init__(self) -> None:
            self.forwarded: list[dict[str, Any]] = []

        def send_notification(self, notification: dict[str, Any]) -> None:
            del notification

        def close(self) -> None:
            return None

        def send_request(
            self,
            request: dict[str, Any],
            *,
            on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
        ) -> dict[str, Any]:
            del on_notification
            req_id = request.get("id")
            method = request.get("method")
            params = request.get("params") or {}
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "oo", "version": "1.0"}},
                }
            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "get_account_info", "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "get_all_positions", "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "get_orders", "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "place_stock_order", "inputSchema": {"type": "object", "properties": {}}},
                        ]
                    },
                }
            name = params.get("name")
            if name == "get_account_info":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"equity": "100000", "cash": "60000"})}]}}
            if name == "get_all_positions":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "[]"}]}}
            if name == "get_orders":
                open_orders = [
                    # Resting entry BUY 400 NVDA @ $135 = $54,000 pending
                    {"id": "ord_buy", "symbol": "NVDA", "side": "buy", "qty": "400", "type": "limit", "limit_price": "135.0", "status": "new"},
                    # Protective SELL STOP should NOT inflate buy/gross exposure!
                    {"id": "ord_stp", "symbol": "AAPL", "side": "sell", "qty": "100", "type": "stop", "stop_price": "200.0", "status": "held"},
                ]
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(open_orders)}]}}
            if name == "place_stock_order":
                self.forwarded.append(params.get("arguments") or {})
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"id": "ord_ok"})}]}}
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown"}}

    oo_up = _OpenOrdersUpstream()
    oo_prov = PassivePortfolioProvider()
    oo_svc = FirewallService.from_data_dir(
        tmp_path / "oo_state",
        policy=RiskPolicy(max_order_notional_usd=50_000.0, require_stop_loss=False),
        initialize_armed=True,
        portfolio_provider=oo_prov,
    )
    oo_engine = MCPProxyEngine(
        service=oo_svc,
        adapter=AlpacaMCPAdapter(),
        upstream=oo_up,
        portfolio_provider=oo_prov,
        held_store=HeldOrderStore(tmp_path / "oo_state" / "held.json"),
        confirm_above_usd=None,
        auto_hydrate=True,
    )
    oo_resp = oo_engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {"symbol": "NVDA", "side": "buy", "qty": 100, "type": "limit", "limit_price": 135.0},
            },
        }
    )
    assert oo_resp is not None and oo_resp["result"]["isError"] is True
    oo_body = json.loads(oo_resp["result"]["content"][0]["text"])
    assert "INSUFFICIENT_CASH" in oo_body["reason_codes"]
    assert oo_body["metrics"]["pending_buy_notional_usd"] == pytest.approx(54_000.0)
    assert oo_up.forwarded == []

    # 4. Shared --state-dir injected identically across Claude & Cursor MCP configs
    home_dir = tmp_path / "shared_home"
    claude_cfg = home_dir / ".claude.json"
    cursor_cfg = home_dir / ".cursor" / "mcp.json"
    cursor_cfg.parent.mkdir(parents=True, exist_ok=True)
    server_entry = {"mcpServers": {"alpaca": {"command": "uvx", "args": ["alpaca-mcp-server"]}}}
    claude_cfg.write_text(json.dumps(server_entry), encoding="utf-8")
    cursor_cfg.write_text(json.dumps(server_entry), encoding="utf-8")
    wrap_mcp_configs(home=home_dir)
    expected_sd = default_proxy_state_dir("alpaca", home=home_dir)
    c_args = json.loads(claude_cfg.read_text())["mcpServers"]["alpaca"]["args"]
    u_args = json.loads(cursor_cfg.read_text())["mcpServers"]["alpaca"]["args"]
    assert "--state-dir" in c_args and c_args[c_args.index("--state-dir") + 1] == expected_sd
    assert "--state-dir" in u_args and u_args[u_args.index("--state-dir") + 1] == expected_sd


def test_secret_isolation_audit_sig_default_async_holds_and_core_math(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert DEFAULT_CLOUD_API_URL == "https://api.clearfills.com"

    # 1. SubprocessMCPClient strips ClearFills/AI/cloud secrets unless allowlisted
    env_dump_script = tmp_path / "env_echo.py"
    env_dump_script.write_text(
        "import json, os, sys\n"
        "for raw in sys.stdin:\n"
        "    req = json.loads(raw)\n"
        "    keys = sorted(os.environ.keys())\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': keys}), flush=True)\n"
        "    break\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CLEARFILLS_API_KEY", "cf_secret_key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("APCA_API_KEY_ID", "pk_alpaca_ok")

    client_stripped = SubprocessMCPClient([sys.executable, str(env_dump_script)], env_allowlist=["APCA_API_KEY_ID"])
    try:
        resp_env = client_stripped.send_request({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    finally:
        client_stripped.close()
    child_keys = set(resp_env["result"])
    assert "APCA_API_KEY_ID" in child_keys
    assert "CLEARFILLS_API_KEY" not in child_keys
    assert "ANTHROPIC_API_KEY" not in child_keys
    assert "OPENAI_API_KEY" not in child_keys
    assert "AWS_SECRET_ACCESS_KEY" not in child_keys

    # 2. AuditLedger.verify_chain & build_proxy_report auto-discover authority_ed25519.pub and enforce signatures
    audit_dir = tmp_path / "audit_sig"
    svc = FirewallService.from_data_dir(audit_dir, initialize_armed=True, clock=_now)
    svc.propose(
        TradeProposal(
            agent_id="a",
            venue="ibkr",
            symbol="AAPL",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=10.0,
            limit_price=100.0,
            stop_price=95.0,
            created_at=_now(),
        ),
        PortfolioSnapshot(account_id="A", nav_usd=1_000_000.0, cash_usd=1_000_000.0, timestamp=_now()),
    )
    assert (audit_dir / "authority_ed25519.pub").exists()
    assert svc.ledger.verify_chain()[0] is True
    assert svc.verify_audit().valid is True
    assert build_proxy_report(audit_dir)["chain_valid"] is True

    # Forge entry stripping signature & recomputing chain hash -> default verify_chain catches missing signature!
    lines = svc.ledger.ledger_path.read_text(encoding="utf-8").splitlines()
    forged = json.loads(lines[-1])
    forged.pop("signature", None)
    import hashlib
    from clearfills_firewall.canonical import canonical_json_bytes

    forged["entry_hash"] = hashlib.sha256(
        canonical_json_bytes({k: v for k, v in forged.items() if k != "entry_hash"})
    ).hexdigest()
    lines[-1] = json.dumps(forged)
    svc.ledger.ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert svc.ledger.verify_chain()[0] is False
    assert svc.verify_audit().valid is False
    assert build_proxy_report(audit_dir)["chain_valid"] is False

    # 3. Async hold mode returns immediately with approval URL + check_hold resumes without schema pin drift
    class _CloudUpstream:
        def __init__(self) -> None:
            self.forwarded: list[dict[str, Any]] = []

        def send_notification(self, notification: dict[str, Any]) -> None:
            del notification

        def close(self) -> None:
            return None

        def send_request(
            self,
            request: dict[str, Any],
            *,
            on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
        ) -> dict[str, Any]:
            del on_notification
            req_id = request.get("id")
            method = request.get("method")
            params = request.get("params") or {}
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "c", "version": "1"}},
                }
            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "get_account_info", "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "get_all_positions", "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "place_stock_order", "inputSchema": {"type": "object", "properties": {}}},
                        ]
                    },
                }
            name = params.get("name")
            if name == "get_account_info":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"equity": "1000000", "cash": "500000"})}]}}
            if name == "get_all_positions":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "[]"}]}}
            if name == "place_stock_order":
                self.forwarded.append(params.get("arguments") or {})
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"id": "ord_async"})}]}}
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown"}}

    cloud_state = {"status": "pending"}

    def _cloud_transport(method: str, path: str, body: Optional[dict[str, Any]]) -> dict[str, Any]:
        if method == "POST" and path == "/api/v1/cloud/approvals":
            assert body is not None
            cloud_state["order_hash"] = body["order_hash"]
            return {"approval_id": "apr_async_1", "approval_url": "https://app.clearfills.com/approvals/apr_async_1", "status": "pending"}
        if method == "GET" and path.startswith("/api/v1/cloud/approvals/"):
            if cloud_state["status"] == "approved":
                return {
                    "approval_id": "apr_async_1",
                    "status": "approved",
                    "symbol": "NVDA",
                    "side": "BUY",
                    "order_type": "LIMIT",
                    "quantity": 20.0,
                    "limit_price": 135.0,
                    "stop_price": 130.0,
                    "order_hash": cloud_state.get("order_hash"),
                    "webauthn_verified": True,
                }
            return {"approval_id": "apr_async_1", "status": cloud_state["status"]}
        if method == "POST" and path.endswith("/executed"):
            return {"ok": True}
        raise AssertionError(f"Unexpected cloud call: {method} {path}")

    async_up = _CloudUpstream()
    async_prov = PassivePortfolioProvider()
    async_svc = FirewallService.from_data_dir(
        tmp_path / "async_state",
        policy=RiskPolicy(human_confirm_above_usd=100.0),
        initialize_armed=True,
        portfolio_provider=async_prov,
    )
    async_engine = MCPProxyEngine(
        service=async_svc,
        adapter=AlpacaMCPAdapter(),
        upstream=async_up,
        portfolio_provider=async_prov,
        held_store=HeldOrderStore(tmp_path / "async_state" / "held.json"),
        confirm_above_usd=100.0,
        cloud=True,
        cloud_api_key="cf_test",
        cloud_transport=_cloud_transport,
        allow_unpinned_cloud=True,
        wait_for_approval_seconds=0,
    )
    tools_resp = async_engine.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert "clearfills_check_hold" in tool_names

    hold_resp = async_engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 20,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert hold_resp is not None and hold_resp["result"]["isError"] is False
    hold_body = json.loads(hold_resp["result"]["content"][0]["text"])
    assert hold_body["clearfills_status"] == "HELD_FOR_CONFIRMATION"
    assert hold_body["async_hold"] is True
    assert hold_body["approval_url"] == "https://app.clearfills.com/approvals/apr_async_1"
    hold_id = hold_body["hold_id"]
    assert async_up.forwarded == []

    # Pending check
    chk_pending = async_engine.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "clearfills_check_hold", "arguments": {"hold_id": hold_id}}}
    )
    assert chk_pending is not None
    assert json.loads(chk_pending["result"]["content"][0]["text"])["clearfills_status"] in {"PENDING", "PENDING_CONFIRMATION"}

    # Operator approves -> clearfills_check_hold dispatches once!
    cloud_state["status"] = "approved"
    chk_done = async_engine.handle_message(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "clearfills_check_hold", "arguments": {"hold_id": hold_id}}}
    )
    assert chk_done is not None
    assert json.loads(chk_done["result"]["content"][0]["text"])["clearfills_status"] == "CLOUD_APPROVED_AND_FORWARDED"
    assert len(async_up.forwarded) == 1

    # 4. Core math & config validations: invalid no_entries_after_et, PFIC XUS/ZSP + .TSX, short-cover BUY, flip no double-count
    for bad_et in ("25:00", "15:75", "bad"):
        with pytest.raises(ValidationError):
            RiskPolicy(no_entries_after_et=bad_et)

    default_policy = RiskPolicy()
    assert "XUS" in default_policy.pfic_symbols
    assert "ZSP" in default_policy.pfic_symbols

    ks_core = KillSwitch(tmp_path / "ks_core.json")
    ks_core.initialize_armed(actor="test")
    tax_policy = RiskPolicy(is_us_tax_person=True, require_stop_loss=False)
    flat_pf = PortfolioSnapshot(account_id="A", nav_usd=1_000_000.0, cash_usd=1_000_000.0, timestamp=_now())
    for pfic_sym in ("XUS", "ZSP", "SHOP.TSX"):
        dec_pfic = evaluate_proposal(
            TradeProposal(
                agent_id="a",
                venue="ibkr",
                symbol=pfic_sym,
                side=Side.BUY,
                order_type=OrderType.LIMIT,
                quantity=10.0,
                limit_price=50.0,
                created_at=_now(),
            ),
            flat_pf,
            tax_policy,
            ks_core,
            now=_now(),
        )
        assert dec_pfic.approved is False
        assert "PFIC_FORBIDDEN_FOR_US_PERSON" in dec_pfic.reason_codes

    # Short-cover BUY allowed even with missing stop_price during daily loss limit breach
    short_pf = PortfolioSnapshot(
        account_id="A",
        nav_usd=100_000.0,
        cash_usd=50_000.0,
        daily_pnl_usd=-5_000.0,
        open_positions=[Position(symbol="NVDA", venue="ibkr", quantity=-50.0, avg_entry_price=135.0, current_price=135.0)],
        timestamp=_now(),
    )
    dec_cover = evaluate_proposal(
        TradeProposal(
            agent_id="a",
            venue="ibkr",
            symbol="NVDA",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=50.0,
            limit_price=135.0,
            created_at=_now(),
        ),
        short_pf,
        RiskPolicy(max_daily_loss_pct=2.0, require_stop_loss=True),
        ks_core,
        now=_now(),
    )
    assert dec_cover.approved is True

    # Flip position (long 50 -> SELL 80 -> net short 30) avoids double-counting existing exposure
    long_pf = PortfolioSnapshot(
        account_id="A",
        nav_usd=100_000.0,
        cash_usd=50_000.0,
        open_positions=[Position(symbol="NVDA", venue="ibkr", quantity=50.0, avg_entry_price=100.0, current_price=100.0)],
        timestamp=_now(),
    )
    dec_flip = evaluate_proposal(
        TradeProposal(
            agent_id="a",
            venue="ibkr",
            symbol="NVDA",
            side=Side.SELL,
            order_type=OrderType.LIMIT,
            quantity=80.0,
            limit_price=100.0,
            stop_price=105.0,
            created_at=_now(),
        ),
        long_pf,
        RiskPolicy(
            allow_shorting=True,
            max_order_notional_usd=20_000.0,
            max_position_concentration_pct=10.0,
            max_gross_exposure_pct=10.0,
        ),
        ks_core,
        now=_now(),
    )
    # Post-flip net symbol exposure is (80 - 50) * $100 = $3,000 = 3% (<= 10%), NOT $5,000 + $8,000 = 13%!
    assert dec_flip.approved is True
    assert dec_flip.metrics["projected_position_concentration_pct"] == pytest.approx(3.0)
    assert dec_flip.metrics["projected_gross_exposure_pct"] == pytest.approx(3.0)
