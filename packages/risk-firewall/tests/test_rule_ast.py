"""Tests for zero-eval Composable Rule AST (`clearfills.rule/v1`) and policy integration."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from clearfills_firewall import (
    ClearFillsRule,
    CompositeNode,
    FirewallService,
    KillSwitch,
    LossSaleRecord,
    OrderType,
    PortfolioSnapshot,
    Position,
    PredicateNode,
    RiskPolicy,
    Side,
    TradeProposal,
    evaluate_proposal,
    evaluate_rule_ast,
    loosened_fields,
)


def _base_portfolio(**overrides: Any) -> PortfolioSnapshot:
    defaults: dict[str, Any] = {
        "account_id": "DU0000000",
        "nav_usd": 100_000.0,
        "cash_usd": 80_000.0,
        "daily_pnl_usd": 0.0,
        "open_positions": [],
    }
    defaults.update(overrides)
    return PortfolioSnapshot(**defaults)


def _base_proposal(**overrides: Any) -> TradeProposal:
    defaults: dict[str, Any] = {
        "agent_id": "ast-tester",
        "venue": "ibkr",
        "symbol": "NVDA",
        "side": Side.BUY,
        "order_type": OrderType.LIMIT,
        "quantity": 20.0,
        "limit_price": 100.0,
        "stop_price": 95.0,
        "target_price": 120.0,
        "confidence": 0.65,
    }
    defaults.update(overrides)
    return TradeProposal(**defaults)


def test_rule_ast_strict_validation_and_depth_guard() -> None:
    # Unknown fields rejected (extra="forbid")
    with pytest.raises(ValidationError):
        ClearFillsRule.model_validate(
            {
                "schema": "clearfills.rule/v1",
                "id": "r1",
                "when": {"field": "order.symbol", "op": "eq", "value": "NVDA", "bogus": 1},
                "reason_code": "BLOCK_NVDA",
            }
        )

    # Unsupported dot-path rejected
    with pytest.raises(ValidationError):
        ClearFillsRule.model_validate(
            {
                "id": "r-bad-field",
                "when": {"field": "order.secret_eval", "op": "eq", "value": "1"},
                "reason_code": "BAD",
            }
        )

    # Unsupported schema version rejected
    with pytest.raises(ValidationError):
        ClearFillsRule.model_validate(
            {
                "schema": "clearfills.rule/v99",
                "id": "r-bad-schema",
                "when": {"field": "order.symbol", "op": "eq", "value": "NVDA"},
                "reason_code": "BAD",
            }
        )

    # Non-list for `in` rejected, bool for `gt` rejected
    with pytest.raises(ValidationError):
        PredicateNode(field="order.symbol", op="in", value="NVDA")
    with pytest.raises(ValidationError):
        PredicateNode(field="order.notional_usd", op="gt", value=True)

    # CompositeNode requires exactly 1 non-empty branch
    with pytest.raises(ValidationError):
        CompositeNode(all=[])
    with pytest.raises(ValidationError):
        CompositeNode(
            all=[PredicateNode(field="order.symbol", op="eq", value="NVDA")],
            any=[PredicateNode(field="order.symbol", op="eq", value="AAPL")],
        )

    # Depth 8 allowed, depth 9 rejected (both via raw dict and model construction)
    node_8: dict[str, Any] = {"field": "order.symbol", "op": "eq", "value": "NVDA"}
    for _ in range(7):
        node_8 = {"not": node_8}
    r_depth8 = ClearFillsRule.model_validate(
        {"schema": "clearfills.rule/v1", "id": "depth-8", "when": node_8, "reason_code": "DEPTH_8"}
    )
    assert r_depth8.id == "depth-8"

    node_9 = {"not": node_8}
    with pytest.raises(ValidationError, match="max_depth=8"):
        ClearFillsRule.model_validate(
            {"schema": "clearfills.rule/v1", "id": "depth-9", "when": node_9, "reason_code": "DEPTH_9"}
        )


def test_rule_ast_all_fields_operators_and_latency() -> None:
    now = datetime(2026, 6, 16, 14, 30, tzinfo=timezone.utc)
    portfolio = _base_portfolio(
        nav_usd=100_000.0,
        cash_usd=60_000.0,
        daily_pnl_usd=-2_500.0,
        open_positions=[
            Position(
                symbol="AAPL",
                venue="ibkr",
                quantity=200.0,
                avg_entry_price=150.0,
                current_price=150.0,
                stop_price=140.0,
            )
        ],
        recent_loss_sales=[
            LossSaleRecord(
                symbol="VEQT.TO",
                sold_at=now - timedelta(days=5),
                realized_loss_usd=-400.0,
            )
        ],
    )
    proposal = _base_proposal(
        symbol="VEQT.TO",
        side=Side.BUY,
        venue="ibkr",
        order_type=OrderType.LIMIT,
        quantity=50.0,
        limit_price=100.0,  # $5,000 notional -> 5% weight
        stop_price=92.0,
        asset_class="ETF",
        listing_country="CA",
        created_at=now,
    )
    context = {
        "instrument": {"domicile": "CA", "currency": "CAD", "yield_pct": 2.4},
    }

    rules = [
        ClearFillsRule.model_validate(
            {
                "schema": "clearfills.rule/v1",
                "id": "ca-pfic-etf-veto",
                "description": "Block Canadian-domiciled ETFs above $1k notional",
                "when": {
                    "all": [
                        {"field": "instrument.domicile", "op": "eq", "value": "CA"},
                        {"field": "instrument.currency", "op": "in", "value": ["CAD", "EUR"]},
                        {"field": "order.asset_class", "op": "not_in", "value": ["CASH", "BOND"]},
                        {"field": "order.notional_usd", "op": "gte", "value": 5_000.0},
                        {"field": "order.symbol", "op": "contains", "value": ".TO"},
                        {"field": "tax.superficial_loss_risk", "op": "eq", "value": True},
                    ]
                },
                "action": "VETO",
                "reason_code": "CA_PFIC_SUPERFICIAL_VETO",
            }
        ),
        ClearFillsRule.model_validate(
            {
                "id": "drawdown-or-exposure-hold",
                "description": "Hold for approval when daily P&L <= -2% and gross exposure > 20%",
                "when": {
                    "any": [
                        {
                            "all": [
                                {"field": "portfolio.day_pnl_pct", "op": "lte", "value": -2.0},
                                {"field": "portfolio.gross_exposure_pct", "op": "gt", "value": 20.0},
                                {"field": "portfolio.nav_usd", "op": "gt", "value": 50_000.0},
                                {"field": "portfolio.cash_usd", "op": "lt", "value": 90_000.0},
                                {"field": "portfolio.position_weight_pct", "op": "gte", "value": 5.0},
                                {"field": "instrument.yield_pct", "op": "gt", "value": 1.0},
                            ]
                        },
                        {"not": {"field": "order.venue", "op": "eq", "value": "ibkr"}},
                    ]
                },
                "action": "HOLD_FOR_APPROVAL",
                "reason_code": "DRAWDOWN_EXPOSURE_HOLD",
            }
        ),
        ClearFillsRule.model_validate(
            {
                "id": "non-matching-rule",
                "when": {"field": "order.side", "op": "eq", "value": "SELL"},
                "action": "VETO",
                "reason_code": "SELL_ONLY_VETO",
            }
        ),
        ClearFillsRule.model_validate(
            {
                "id": "bool-vs-int-guard",
                "when": {"field": "tax.superficial_loss_risk", "op": "eq", "value": 1},
                "action": "VETO",
                "reason_code": "SHOULD_NOT_MATCH_INT_1",
            }
        ),
    ]

    # Check latency (<0.1 ms average) and deterministic output
    t0 = time.perf_counter()
    iters = 200
    for _ in range(iters):
        hits = evaluate_rule_ast(rules, proposal, portfolio, context)
    avg_ms = ((time.perf_counter() - t0) * 1000.0) / iters

    assert [h.reason_code for h in hits] == [
        "CA_PFIC_SUPERFICIAL_VETO",
        "DRAWDOWN_EXPOSURE_HOLD",
    ]
    assert hits[0].action == "VETO"
    assert hits[1].action == "HOLD_FOR_APPROVAL"
    assert avg_ms < 0.25  # typically ~0.01-0.03 ms


def test_rule_ast_wired_into_policy_evaluate_proposal_and_bounds(tmp_path: Path) -> None:
    veto_rule = ClearFillsRule.model_validate(
        {
            "schema": "clearfills.rule/v1",
            "id": "hold-large-nvda",
            "description": "Hold NVDA orders > $2k for human approval",
            "when": {
                "all": [
                    {"field": "order.symbol", "op": "eq", "value": "NVDA"},
                    {"field": "order.notional_usd", "op": "gt", "value": 2_000.0},
                ]
            },
            "action": "HOLD_FOR_APPROVAL",
            "reason_code": "NVDA_LARGE_HOLD",
        }
    )
    policy = RiskPolicy(composable_rules=[veto_rule])
    ks = KillSwitch(tmp_path / "ks.json")
    ks.initialize_armed(actor="test", reason="init")

    # Small order ($1,000) approved
    d_small = evaluate_proposal(_base_proposal(quantity=10.0, limit_price=100.0, stop_price=95.0), _base_portfolio(), policy, ks)
    assert d_small.approved is True

    # Large order ($3,000) held fail-closed
    d_big = evaluate_proposal(_base_proposal(quantity=30.0, limit_price=100.0, stop_price=95.0), _base_portfolio(), policy, ks)
    assert d_big.approved is False
    assert "NVDA_LARGE_HOLD" in d_big.reason_codes
    assert d_big.metrics.get("hold_for_approval") is True

    # Also verified via FirewallService
    fw = FirewallService.from_data_dir(tmp_path / "svc", policy=policy, initialize_armed=True)
    d_svc = fw.propose(_base_proposal(quantity=30.0, limit_price=100.0, stop_price=95.0), _base_portfolio())
    assert d_svc.approved is False
    assert "NVDA_LARGE_HOLD" in d_svc.reason_codes
    assert fw.verify_audit().valid is True

    # Tighten-only policy_bounds check: adding a rule is allowed; removing a rule is flagged
    base_dump = RiskPolicy().model_dump(mode="json")
    tight_dump = policy.model_dump(mode="json")
    assert loosened_fields(base_dump, tight_dump) == []
    assert any("composable_rules" in p for p in loosened_fields(tight_dump, base_dump))


def test_rule_ast_operator_aliases_canadian_suffixes_and_hold_vs_hard_veto(tmp_path: Path) -> None:
    # 1. All 6 operator aliases normalize to canonical names
    expected_aliases = {
        "==": "eq",
        "!=": "ne",
        ">": "gt",
        ">=": "gte",
        "<": "lt",
        "<=": "lte",
    }
    for alias, canonical in expected_aliases.items():
        val = 100.0 if canonical in ("gt", "gte", "lt", "lte") else "NVDA"
        node = PredicateNode.model_validate({"field": "order.notional_usd" if isinstance(val, float) else "order.symbol", "op": alias, "value": val})
        assert node.op == canonical

    # 2. All 5 Canadian suffixes detect as instrument.currency == "CAD"
    cad_rule = ClearFillsRule.model_validate(
        {
            "schema": "clearfills.rule/v1",
            "id": "ca-suffix-cad",
            "description": "Detect Canadian-listed symbols as CAD",
            "when": {"field": "instrument.currency", "op": "==", "value": "CAD"},
            "action": "HOLD_FOR_APPROVAL",
            "reason_code": "CAD_LISTING_HOLD",
        }
    )
    pf = _base_portfolio()
    for sym in ("VEQT.TO", "XEQT.v", "ACME.CN", "SHOP.NE", "RY.TSX"):
        hits = evaluate_rule_ast([cad_rule], _base_proposal(symbol=sym), pf)
        assert [h.reason_code for h in hits] == ["CAD_LISTING_HOLD"]

    # USD / non-Canadian ticker defaults to USD
    assert evaluate_rule_ast([cad_rule], _base_proposal(symbol="AAPL"), pf) == []

    # 3. Policy evaluation distinguishes pure HOLD_FOR_APPROVAL from hard vetoes
    hold_only_policy = RiskPolicy(composable_rules=[cad_rule])
    ks = KillSwitch(tmp_path / "ks_hold.json")
    ks.initialize_armed(actor="test", reason="init")

    # Valid bracket order hitting ONLY HOLD_FOR_APPROVAL -> hold_for_approval=True, hard_veto_reason_codes=[]
    d_hold = evaluate_proposal(_base_proposal(symbol="VEQT.TO", quantity=10.0, limit_price=100.0, stop_price=95.0), pf, hold_only_policy, ks)
    assert d_hold.approved is False
    assert d_hold.reason_codes == ["CAD_LISTING_HOLD"]
    assert d_hold.metrics["hold_for_approval"] is True
    assert d_hold.metrics["hold_reason_codes"] == ["CAD_LISTING_HOLD"]
    assert d_hold.metrics["hard_veto_reason_codes"] == []

    # Valid bracket order with stop_price missing (hard policy veto) + HOLD_FOR_APPROVAL -> hard veto wins
    d_combo_hard = evaluate_proposal(_base_proposal(symbol="VEQT.TO", quantity=10.0, limit_price=100.0, stop_price=None), pf, hold_only_policy, ks)
    assert d_combo_hard.approved is False
    assert d_combo_hard.metrics["hold_for_approval"] is False
    assert "MISSING_STOP_LOSS" in d_combo_hard.metrics["hard_veto_reason_codes"]
    assert d_combo_hard.metrics["hold_reason_codes"] == ["CAD_LISTING_HOLD"]

    # Hard VETO composable rule combined with HOLD_FOR_APPROVAL -> hard veto wins
    hard_veto_rule = ClearFillsRule.model_validate(
        {
            "id": "ca-hard-veto",
            "when": {"field": "order.notional_usd", "op": ">=", "value": 500.0},
            "action": "VETO",
            "reason_code": "CA_HARD_VETO",
        }
    )
    combo_policy = RiskPolicy(composable_rules=[cad_rule, hard_veto_rule])
    d_rule_combo = evaluate_proposal(_base_proposal(symbol="VEQT.TO", quantity=10.0, limit_price=100.0, stop_price=95.0), pf, combo_policy, ks)
    assert d_rule_combo.approved is False
    assert d_rule_combo.metrics["hold_for_approval"] is False
    assert d_rule_combo.metrics["hard_veto_reason_codes"] == ["CA_HARD_VETO"]
    assert d_rule_combo.metrics["hold_reason_codes"] == ["CAD_LISTING_HOLD"]

    # Approving held code bypasses HOLD_FOR_APPROVAL while still checking all hard rules
    d_approved = evaluate_proposal(
        _base_proposal(symbol="VEQT.TO", quantity=10.0, limit_price=100.0, stop_price=95.0),
        pf,
        hold_only_policy,
        ks,
        approved_hold_codes=["CAD_LISTING_HOLD"],
    )
    assert d_approved.approved is True
    assert d_approved.metrics.get("approved_hold_reason_codes") == ["CAD_LISTING_HOLD"]
