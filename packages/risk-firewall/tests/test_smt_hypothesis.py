"""Hypothesis differential property tests: Python evaluate_proposal vs Z3 SMT ground truth."""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import pytest

z3 = pytest.importorskip("z3")
hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402

from clearfills_firewall import (  # noqa: E402
    ClearFillsRule,
    KillSwitch,
    OrderType,
    PortfolioSnapshot,
    Position,
    RiskPolicy,
    Side,
    SleevePolicy,
    TradeProposal,
    VenueType,
    evaluate_proposal,
)
from clearfills_firewall.smt_prover import evaluate_policy_z3_ground  # noqa: E402


def _python_verdict(
    proposal: TradeProposal,
    portfolio: PortfolioSnapshot,
    policy: RiskPolicy,
    *,
    rule_context: dict[str, Any],
    now: datetime,
    daily_cum_notional: float,
    recent_orders_1m: int,
    tmp_dir: Path,
) -> Literal["ALLOW", "HOLD_FOR_APPROVAL", "VETO"]:
    ks = KillSwitch(tmp_dir / "ks.json")
    ks.initialize_armed(actor="hyp", reason="differential")
    dec = evaluate_proposal(
        proposal,
        portfolio,
        policy,
        ks,
        daily_cumulative_notional_usd=daily_cum_notional,
        recent_order_count_1m=recent_orders_1m,
        rule_context=rule_context,
        now=now,
    )
    if dec.metrics.get("hard_veto_reason_codes"):
        return "VETO"
    if not dec.approved:
        if dec.metrics.get("hold_for_approval"):
            return "HOLD_FOR_APPROVAL"
        return "VETO"
    return "ALLOW"


_SYMBOLS = st.sampled_from(["NVDA", "AAPL", "MSFT", "TSLA", "XUS", "ZSP", "SHOP.TO", "AAPL260116C00220000", "ESH6", "KXBTC"])
_VENUES = st.sampled_from(["ibkr", "alpaca", "polymarket", "kalshi"])
_ASSET_CLASSES = st.sampled_from([None, "etf", "ETF", "  Stk ", "OPT"])
_CURRENCIES = st.sampled_from([None, "usd", "USD", "cad", "CAD"])
_TIFS = st.sampled_from([None, "day", "DAY", "gtc", "IOC"])


@st.composite
def _differential_cases(draw: st.DrawFn) -> dict[str, Any]:
    now = datetime(2026, 6, 16, 14, 30, tzinfo=timezone.utc)  # Tuesday 10:30 ET
    symbol = draw(_SYMBOLS)
    venue = draw(_VENUES)
    if symbol == "AAPL260116C00220000":
        vtype = VenueType.OPTIONS
    elif symbol == "ESH6":
        vtype = VenueType.FUTURES
    elif venue in {"polymarket", "kalshi"}:
        vtype = VenueType.PREDICTION_MARKET
    else:
        vtype = draw(st.sampled_from([VenueType.EQUITY, VenueType.CRYPTO]))

    side = draw(st.sampled_from([Side.BUY, Side.SELL]))
    order_type = draw(st.sampled_from([OrderType.LIMIT, OrderType.MARKET]))
    qty = float(draw(st.integers(min_value=1, max_value=80)))

    if vtype == VenueType.PREDICTION_MARKET:
        limit_px = float(draw(st.sampled_from([0.10, 0.35, 0.55, 0.85]))) if order_type == OrderType.LIMIT else None
        ref_px = float(draw(st.sampled_from([0.15, 0.40, 0.55, 0.80]))) if draw(st.booleans()) else None
    else:
        limit_px = float(draw(st.sampled_from([0.01, 50.0, 100.0, 135.0, 220.0]))) if order_type == OrderType.LIMIT else None
        ref_px = float(draw(st.sampled_from([50.0, 100.0, 135.0, 220.0]))) if draw(st.booleans()) else None

    # Stop/target price choices (valid, tight, invalid direction, or omitted)
    anchor = limit_px if limit_px is not None else (ref_px or 100.0)
    stop_mode = draw(st.sampled_from(["none", "valid_tight", "valid_wide", "wrong_dir"]))
    stop_px = None
    if stop_mode == "valid_tight":
        stop_px = round(anchor * (0.99 if side == Side.BUY else 1.01), 4)
    elif stop_mode == "valid_wide":
        stop_px = round(anchor * (0.85 if side == Side.BUY else 1.15), 4)
    elif stop_mode == "wrong_dir":
        stop_px = round(anchor * (1.05 if side == Side.BUY else 0.95), 4)

    target_mode = draw(st.sampled_from(["none", "valid", "wrong_dir"]))
    target_px = None
    if target_mode == "valid":
        target_px = round(anchor * (1.20 if side == Side.BUY else 0.80), 4)
    elif target_mode == "wrong_dir":
        target_px = round(anchor * (0.90 if side == Side.BUY else 1.10), 4)

    nav_usd = float(draw(st.sampled_from([10_000.0, 100_000.0, 500_000.0, 2_000_000.0])))
    cash_usd = float(draw(st.sampled_from([0.0, 1_500.0, 50_000.0, 500_000.0])))
    daily_pnl_usd = float(draw(st.sampled_from([0.0, -500.0, -30_000.0])))

    positions: list[Position] = []
    pos_mode = draw(st.sampled_from(["flat", "same_long_small", "same_long_large", "same_short", "other_pos"]))
    pos_px = ref_px or limit_px or 100.0
    if pos_mode == "same_long_small":
        positions.append(
            Position(
                symbol=symbol,
                venue=venue,
                venue_type=vtype,
                quantity=10.0,
                avg_entry_price=pos_px,
                current_price=pos_px,
                stop_price=round(pos_px * 0.95, 4) if vtype != VenueType.PREDICTION_MARKET else None,
            )
        )
    elif pos_mode == "same_long_large":
        positions.append(
            Position(
                symbol=symbol,
                venue=venue,
                venue_type=vtype,
                quantity=100.0,
                avg_entry_price=pos_px,
                current_price=pos_px,
                stop_price=round(pos_px * 0.95, 4),
            )
        )
    elif pos_mode == "same_short":
        positions.append(
            Position(
                symbol=symbol,
                venue=venue,
                venue_type=vtype,
                quantity=-25.0,
                avg_entry_price=pos_px,
                current_price=pos_px,
                stop_price=round(pos_px * 1.05, 4),
            )
        )
    elif pos_mode == "other_pos":
        positions.append(
            Position(
                symbol="AMD",
                venue="ibkr",
                venue_type=VenueType.EQUITY,
                quantity=50.0,
                avg_entry_price=100.0,
                current_price=100.0,
                stop_price=None if draw(st.booleans()) else 95.0,
            )
        )

    pending_buy = float(draw(st.sampled_from([0.0, 5_000.0])))
    pending_sym = float(draw(st.sampled_from([0.0, 3_000.0])))
    pending_gross = max(pending_buy, pending_sym)

    portfolio = PortfolioSnapshot(
        account_id="HYP-001",
        nav_usd=nav_usd,
        cash_usd=cash_usd,
        daily_pnl_usd=daily_pnl_usd,
        open_positions=positions,
        reference_prices={symbol: ref_px} if ref_px is not None else None,
        pending_buy_notional_usd=pending_buy if pending_buy > 0 else None,
        pending_open_notional_by_symbol={symbol: pending_sym} if pending_sym > 0 else None,
        pending_gross_exposure_usd=pending_gross if pending_gross > 0 else None,
        timestamp=now,
    )

    proposal = TradeProposal(
        agent_id="hyp-agent",
        venue=venue,
        venue_type=vtype,
        symbol=symbol,
        side=side,
        order_type=order_type,
        quantity=qty,
        limit_price=limit_px,
        reference_price_usd=ref_px,
        stop_price=stop_px,
        target_price=target_px,
        confidence=float(draw(st.sampled_from([0.20, 0.55, 0.72]))),
        asset_class=draw(_ASSET_CLASSES),
        time_in_force=draw(_TIFS),
        outside_rth=draw(st.sampled_from([None, False, True])),
        created_at=now,
    )

    allow_market = draw(st.booleans())
    allow_short = draw(st.booleans())
    allow_margin = draw(st.booleans())
    req_stop = draw(st.booleans())
    enforce_kelly = draw(st.booleans())
    us_tax = draw(st.booleans())
    allowed_ac = draw(st.sampled_from([None, ["ETF", "STK"], ["etf"]]))
    use_rules = draw(st.booleans())
    rules: list[ClearFillsRule] = []
    if use_rules:
        rules.append(
            ClearFillsRule(
                id="hyp-veto-cad",
                when={
                    "all": [
                        {"field": "instrument.currency", "op": "eq", "value": "CAD"},
                        {"field": "order.notional_usd", "op": "gt", "value": 2000.0},
                        {"not": {"field": "order.symbol", "op": "in", "value": ["AAPL", "MSFT"]}},
                    ]
                },
                action="VETO",
                reason_code="CAD_CAP",
            )
        )
        rules.append(
            ClearFillsRule(
                id="hyp-hold-tsla",
                when={
                    "any": [
                        {"field": "order.symbol", "op": "contains", "value": "TSL"},
                        {"field": "order.asset_class", "op": "eq", "value": "ETF"},
                        {"field": "order.symbol", "op": "not_in", "value": ["NVDA", "AAPL", "MSFT", "TSLA", "XUS", "ZSP", "AAPL260116C00220000", "ESH6", "KXBTC"]},
                    ]
                },
                action="HOLD_FOR_APPROVAL",
                reason_code="HOLD_REVIEW",
            )
        )

    policy = RiskPolicy(
        allowed_venues=sorted({"ibkr", "alpaca", "polymarket", "kalshi"}),
        allow_market_orders=allow_market,
        allow_shorting=allow_short,
        allow_margin=allow_margin,
        require_stop_loss=req_stop,
        enforce_kelly_sizing=enforce_kelly,
        max_order_notional_usd=float(draw(st.sampled_from([5_000.0, 25_000.0, 50_000.0]))),
        max_daily_cumulative_notional_usd=float(draw(st.sampled_from([20_000.0, 200_000.0]))),
        max_gross_exposure_pct=float(draw(st.sampled_from([100.0, 150.0]))),
        max_net_exposure_pct=draw(st.sampled_from([None, 80.0, 120.0])),
        max_marketable_deviation_bps=float(draw(st.sampled_from([250.0, 500.0]))),
        is_us_tax_person=us_tax,
        allowed_asset_classes=allowed_ac,
        blocked_symbols=["TQQQ", "SQQQ"],
        sleeves={
            "pm_sleeve": SleevePolicy(symbols=["KXBTC"], max_order_notional_usd=15_000.0, require_stop_loss=False),
        },
        composable_rules=rules,
    )

    rule_context = {
        "instrument": {
            "currency": draw(_CURRENCIES),
            "domicile": draw(st.sampled_from([None, "us", "CA"])),
        },
        "tax": {"superficial_loss_risk": draw(st.booleans())},
    }
    daily_cum = float(draw(st.sampled_from([0.0, 5_000.0])))
    recent_1m = draw(st.integers(min_value=0, max_value=6))

    return {
        "now": now,
        "proposal": proposal,
        "portfolio": portfolio,
        "policy": policy,
        "rule_context": rule_context,
        "daily_cum": daily_cum,
        "recent_1m": recent_1m,
    }


@settings(max_examples=220, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(case=_differential_cases())
def test_hypothesis_python_vs_z3_ground_truth_parity(case: dict[str, Any]) -> None:
    with tempfile.TemporaryDirectory(prefix="clearfills_hyp_") as tmp:
        py_verdict = _python_verdict(
            case["proposal"],
            case["portfolio"],
            case["policy"],
            rule_context=case["rule_context"],
            now=case["now"],
            daily_cum_notional=case["daily_cum"],
            recent_orders_1m=case["recent_1m"],
            tmp_dir=Path(tmp),
        )
    z3_verdict = evaluate_policy_z3_ground(
        case["proposal"],
        case["portfolio"],
        case["policy"],
        rule_context=case["rule_context"],
        now=case["now"],
        daily_cumulative_notional_usd=case["daily_cum"],
        recent_order_count_1m=case["recent_1m"],
    )
    assert py_verdict == z3_verdict, (
        f"Python={py_verdict} vs Z3={z3_verdict} for "
        f"proposal={case['proposal'].model_dump()} "
        f"portfolio={case['portfolio'].model_dump()} "
        f"policy={case['policy'].model_dump()} ctx={case['rule_context']}"
    )
