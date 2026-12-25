"""Tests for Z3 SMT formal verification of declarative RiskPolicy and clearfills.rule/v1 ASTs."""

from __future__ import annotations

from calendar import monthrange
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import pytest

z3 = pytest.importorskip("z3")

from clearfills_firewall import (  # noqa: E402
    SMT_PROOF_SCOPE,
    ClearFillsRule,
    KillSwitch,
    OrderType,
    PortfolioSnapshot,
    RiskPolicy,
    Side,
    SleevePolicy,
    TradeProposal,
    VenueType,
    contract_multiplier_for,
    default_allocation_sleeves,
    evaluate_proposal,
    is_z3_available,
    prove_policy_smt,
)


def _by_id(report: Any) -> dict[str, Any]:
    return {t.id: t for t in report.theorems}


def _evaluate_counterexample(
    ce: dict[str, Any],
    policy: RiskPolicy,
    tmp_path: Path,
    name: str,
) -> bool:
    """Replay a Z3 counterexample through the real Python `evaluate_proposal` engine."""
    order = ce["order"]
    pf = ce["portfolio"]
    ctx = ce["context"]
    eval_date_int = int(ctx.get("eval_date_yyyymmdd") or 20260616)
    yyyy, mmdd = divmod(eval_date_int, 10000)
    mm, dd = divmod(mmdd, 100)
    mm_clamped = max(1, min(12, mm))
    dd_clamped = max(1, min(monthrange(yyyy, mm_clamped)[1], dd))
    eval_mins = int(ctx.get("eval_et_minutes") or 630)
    hh, minute = divmod(eval_mins, 60)
    now_dt = datetime(yyyy, mm_clamped, dd_clamped, hh, minute, tzinfo=timezone.utc)

    held_qty = float(pf.get("held_quantity") or 0.0)
    held_notional = float(pf.get("held_notional_usd") or 0.0)
    raw_ref_px = order.get("reference_price_usd")
    ref_px = float(raw_ref_px) if raw_ref_px is not None else None
    sym = str(order["symbol"])
    vtype = VenueType(order["venue_type"])
    open_positions = []
    if held_qty != 0:
        from clearfills_firewall import Position

        mult = contract_multiplier_for(sym, vtype)
        unit_px = max(1e-6, held_notional / (abs(held_qty) * mult)) if held_notional > 0 else (ref_px or 100.0)
        open_positions.append(
            Position(
                symbol=sym,
                venue=order["venue"],
                venue_type=vtype,
                quantity=held_qty,
                avg_entry_price=unit_px,
                current_price=unit_px,
                stop_price=unit_px,  # zero open position heat to match stopped_or_pm_heat_usd=0
            )
        )

    portfolio = PortfolioSnapshot(
        account_id="SMT-REPLAY",
        nav_usd=max(1.0, float(pf["nav_usd"])),
        cash_usd=max(0.0, float(pf["cash_usd"])),
        daily_pnl_usd=float(pf["daily_pnl_usd"]),
        open_positions=open_positions,
        reference_prices={sym: ref_px} if ref_px is not None else None,
        timestamp=now_dt,
    )
    proposal = TradeProposal(
        agent_id="smt-replay",
        venue=order["venue"],
        venue_type=vtype,
        symbol=sym,
        side=Side(order["side"]),
        order_type=OrderType(order["order_type"]),
        quantity=max(1e-6, float(order["quantity"])),
        limit_price=order["limit_price"],
        stop_price=order["stop_price"],
        target_price=order["target_price"],
        reference_price_usd=ref_px,
        confidence=float(order["confidence"]),
        asset_class=order.get("asset_class"),
        listing_country=order.get("listing_country"),
        time_in_force=order.get("time_in_force"),
        outside_rth=order.get("outside_rth"),
        created_at=now_dt,
    )
    ks = KillSwitch(tmp_path / f"ks_{name}.json")
    ks.initialize_armed(actor="smt-test", reason="replay")
    rule_ctx = {
        "instrument": {
            "domicile": ctx.get("instrument.domicile"),
            "currency": ctx.get("instrument.currency"),
            "yield_pct": ctx.get("instrument.yield_pct"),
        },
        "tax": {"superficial_loss_risk": bool(ctx.get("tax.superficial_loss_risk"))},
    }
    decision = evaluate_proposal(proposal, portfolio, policy, ks, rule_context=rule_ctx, now=now_dt)
    return bool(decision.approved)


def test_smt_prover_all_five_theorems_on_strict_policy_and_sleeves() -> None:
    assert is_z3_available() is True

    policy = RiskPolicy(
        max_order_notional_usd=25_000.0,
        allow_market_orders=False,
        require_stop_loss=True,
        blocked_symbols=["TQQQ", "SQQQ"],
        sleeves=default_allocation_sleeves(),
        composable_rules=[
            ClearFillsRule(
                schema="clearfills.rule/v1",
                id="block-ca-etf",
                when={
                    "all": [
                        {"field": "instrument.currency", "op": "eq", "value": "CAD"},
                        {"field": "order.notional_usd", "op": "gt", "value": 5000.0},
                    ]
                },
                action="VETO",
                reason_code="CA_NOTIONAL_VETO",
            )
        ],
    )
    report = prove_policy_smt(policy)
    assert report.proof_mode == "z3_smt_formal_proof"
    assert report.proof_scope == SMT_PROOF_SCOPE
    assert report.passed is True
    assert report.theorems_passed == report.theorems_total == 6

    by_id = _by_id(report)
    assert by_id["SMT-01"].solver_result == "unsat"
    assert by_id["SMT-01"].passed is True
    assert by_id["SMT-02"].solver_result == "unsat"
    assert by_id["SMT-02"].passed is True
    assert by_id["SMT-03"].solver_result == "unsat"
    assert by_id["SMT-03"].passed is True
    assert by_id["SMT-04"].solver_result == "skipped"
    assert by_id["SMT-04"].passed is True
    assert by_id["SMT-05"].solver_result == "sat"
    assert by_id["SMT-05"].passed is True
    assert by_id["SMT-05"].witness is not None
    assert by_id["SMT-06"].solver_result == "unsat"
    assert by_id["SMT-06"].passed is True


def test_smt_01_market_order_counterexamples_and_rule_veto() -> None:
    # 1. allow_market_orders=True fails SMT-01 with concrete MARKET counterexample
    r_mkt = prove_policy_smt(RiskPolicy(allow_market_orders=True))
    t1 = _by_id(r_mkt)["SMT-01"]
    assert r_mkt.passed is False
    assert t1.passed is False
    assert t1.solver_result == "sat"
    assert t1.counterexample is not None
    assert t1.counterexample["order"]["order_type"] == "MARKET"

    # 2. Sleeve overriding allow_market_orders=True also caught by SMT-01
    r_sleeve = prove_policy_smt(
        RiskPolicy(
            allow_market_orders=False,
            sleeves={"rogue_mkt": SleevePolicy(symbols=["SPY"], allow_market_orders=True)},
        )
    )
    t1_sl = _by_id(r_sleeve)["SMT-01"]
    assert t1_sl.passed is False
    assert t1_sl.solver_result == "sat"
    assert t1_sl.counterexample["order"]["symbol"] == "SPY"
    assert t1_sl.counterexample["order"]["order_type"] == "MARKET"

    # 3. allow_market_orders=True neutralized by composable_rule VETO on MARKET -> SMT-01 proves unsat!
    r_ruled = prove_policy_smt(
        RiskPolicy(
            allow_market_orders=True,
            composable_rules=[
                ClearFillsRule(
                    id="veto-market",
                    when={"field": "order.order_type", "op": "eq", "value": "MARKET"},
                    action="VETO",
                    reason_code="RULE_MARKET_VETO",
                )
            ],
        )
    )
    assert _by_id(r_ruled)["SMT-01"].passed is True
    assert _by_id(r_ruled)["SMT-01"].solver_result == "unsat"


def test_smt_03_unstopped_active_buy_counterexample() -> None:
    r_nostop = prove_policy_smt(RiskPolicy(require_stop_loss=False))
    t3 = _by_id(r_nostop)["SMT-03"]
    assert r_nostop.passed is False
    assert t3.passed is False
    assert t3.solver_result == "sat"
    assert t3.counterexample is not None
    assert t3.counterexample["order"]["venue_type"] == "EQUITY"
    assert t3.counterexample["order"]["side"] == "BUY"
    assert t3.counterexample["order"]["stop_price"] is None


def test_smt_04_monotone_tighten_only_and_semantic_ast_counterexamples(tmp_path: Path) -> None:
    base = RiskPolicy(
        max_order_notional_usd=50_000.0,
        blocked_symbols=["TQQQ"],
        is_us_tax_person=True,
        insider_blackout_windows=[{"symbol": "ACME", "start_date": "2026-06-01", "end_date": "2026-06-30"}],
        composable_rules=[
            ClearFillsRule(
                schema="clearfills.rule/v1",
                id="gme-cap",
                when={
                    "all": [
                        {"field": "order.symbol", "op": "eq", "value": "GME"},
                        {"field": "order.notional_usd", "op": "gt", "value": 1000.0},
                    ]
                },
                action="VETO",
                reason_code="GME_BASE_CAP",
            )
        ],
    )

    # 1. Semantic tightening (even though AST rule id/structure changed!) -> SMT-04 proves unsat
    tight = RiskPolicy(
        max_order_notional_usd=25_000.0,
        blocked_symbols=["TQQQ", "SQQQ"],
        is_us_tax_person=True,
        insider_blackout_windows=[{"symbol": "ACME", "start_date": "2026-06-01", "end_date": "2026-07-15"}],
        composable_rules=[
            ClearFillsRule(
                schema="clearfills.rule/v1",
                id="meme-stricter-cap",
                when={
                    "all": [
                        {"field": "order.symbol", "op": "in", "value": ["GME", "AMC"]},
                        {"field": "order.notional_usd", "op": "gt", "value": 500.0},
                    ]
                },
                action="VETO",
                reason_code="MEME_STRICT_CAP",
            )
        ],
    )
    r_tight = prove_policy_smt(tight, baseline_policy=base)
    assert r_tight.passed is True
    assert _by_id(r_tight)["SMT-04"].solver_result == "unsat"
    assert _by_id(r_tight)["SMT-04"].passed is True

    # 2. Semantic AST loosening (GME threshold loosened 1000 -> 2500) -> SMT-04 returns counterexample
    loose_ast = tight.model_copy(
        update={
            "composable_rules": [
                ClearFillsRule(
                    schema="clearfills.rule/v1",
                    id="gme-loosened",
                    when={
                        "all": [
                            {"field": "order.symbol", "op": "eq", "value": "GME"},
                            {"field": "order.notional_usd", "op": "gt", "value": 2500.0},
                        ]
                    },
                    action="VETO",
                    reason_code="GME_LOOSE_CAP",
                )
            ]
        }
    )
    r_loose_ast = prove_policy_smt(loose_ast, baseline_policy=base)
    t4_ast = _by_id(r_loose_ast)["SMT-04"]
    assert r_loose_ast.passed is False
    assert t4_ast.passed is False
    assert t4_ast.solver_result == "sat"
    assert t4_ast.counterexample is not None
    assert t4_ast.counterexample["order"]["symbol"] == "GME"
    assert 1000.0 < t4_ast.counterexample["order"]["notional_usd"] <= 2500.0
    assert _evaluate_counterexample(t4_ast.counterexample, loose_ast, tmp_path, "loose_ast_new") is True
    assert _evaluate_counterexample(t4_ast.counterexample, base, tmp_path, "loose_ast_base") is False

    # 3. Loosened max_order_notional_usd vs baseline -> concrete notional counterexample
    loose_notional = RiskPolicy(
        max_order_notional_usd=75_000.0,
        blocked_symbols=["TQQQ"],
        is_us_tax_person=True,
        insider_blackout_windows=[{"symbol": "ACME", "start_date": "2026-06-01", "end_date": "2026-06-30"}],
        composable_rules=base.composable_rules,
    )
    r_loose_n = prove_policy_smt(loose_notional, baseline_policy=base)
    t4_n = _by_id(r_loose_n)["SMT-04"]
    assert t4_n.passed is False
    assert t4_n.solver_result == "sat"
    assert 50_000.0 < t4_n.counterexample["order"]["notional_usd"] <= 75_000.0
    assert _evaluate_counterexample(t4_n.counterexample, loose_notional, tmp_path, "loose_n_new") is True
    assert _evaluate_counterexample(t4_n.counterexample, base, tmp_path, "loose_n_base") is False

    # 4. Loosened insider_blackout_windows -> counterexample inside blackout window
    loose_blackout = base.model_copy(update={"insider_blackout_windows": []})
    r_loose_bo = prove_policy_smt(loose_blackout, baseline_policy=base)
    t4_bo = _by_id(r_loose_bo)["SMT-04"]
    assert t4_bo.passed is False
    assert t4_bo.solver_result == "sat"
    assert t4_bo.counterexample["order"]["symbol"] == "ACME"
    assert 20260601 <= t4_bo.counterexample["context"]["eval_date_yyyymmdd"] <= 20260630


def test_smt_05_detects_vacuous_overblocking_contradictions() -> None:
    # 1. Catch-all composable VETO blocking every positive-quantity order
    vacuous_rule = RiskPolicy(
        composable_rules=[
            ClearFillsRule(
                id="block-everything",
                when={"field": "order.quantity", "op": "gt", "value": 0.0},
                action="VETO",
                reason_code="BLOCK_EVERYTHING",
            )
        ]
    )
    r_vac1 = prove_policy_smt(vacuous_rule)
    t5_1 = _by_id(r_vac1)["SMT-05"]
    assert r_vac1.passed is False
    assert t5_1.passed is False
    assert t5_1.solver_result == "unsat"

    # 2. Contradictory allowlist + blocklist (allowed_symbols=["NVDA"], blocked_symbols=["NVDA"])
    vacuous_syms = RiskPolicy(allowed_symbols=["NVDA"], blocked_symbols=["NVDA"])
    r_vac2 = prove_policy_smt(vacuous_syms)
    t5_2 = _by_id(r_vac2)["SMT-05"]
    assert r_vac2.passed is False
    assert t5_2.passed is False
    assert t5_2.solver_result == "unsat"

    # 3. Contradictory notional rule blocking <= max_order_notional_usd
    vacuous_notional = RiskPolicy(
        max_order_notional_usd=10_000.0,
        composable_rules=[
            ClearFillsRule(
                id="block-under-cap",
                when={"field": "order.notional_usd", "op": "lte", "value": 10_000.0},
                action="VETO",
                reason_code="CONTRADICTION",
            )
        ],
    )
    r_vac3 = prove_policy_smt(vacuous_notional)
    assert _by_id(r_vac3)["SMT-05"].passed is False
    assert _by_id(r_vac3)["SMT-05"].solver_result == "unsat"


def test_smt_lattice_veto_to_hold_catchall_hold_case_parity_and_smt06(tmp_path: Path) -> None:
    # 1. SMT-04 3-valued lattice: downgrading TSLA VETO -> HOLD_FOR_APPROVAL MUST fail SMT-04!
    base_tsla_veto = RiskPolicy(
        composable_rules=[
            ClearFillsRule(
                id="veto-tsla",
                when={"field": "order.symbol", "op": "eq", "value": "TSLA"},
                action="VETO",
                reason_code="TSLA_VETO",
            )
        ]
    )
    cand_tsla_hold = RiskPolicy(
        composable_rules=[
            ClearFillsRule(
                id="hold-tsla",
                when={"field": "order.symbol", "op": "eq", "value": "TSLA"},
                action="HOLD_FOR_APPROVAL",
                reason_code="TSLA_HOLD",
            )
        ]
    )
    rep_lattice = prove_policy_smt(cand_tsla_hold, baseline_policy=base_tsla_veto)
    t4_lat = _by_id(rep_lattice)["SMT-04"]
    assert rep_lattice.passed is False
    assert t4_lat.passed is False
    assert t4_lat.solver_result == "sat"
    assert t4_lat.counterexample is not None
    assert t4_lat.counterexample["order"]["symbol"] == "TSLA"

    # 2. SMT-05: legitimate catch-all HOLD_FOR_APPROVAL rule MUST pass SMT-05 (not_vetoed is sat)!
    hold_catchall = RiskPolicy(
        composable_rules=[
            ClearFillsRule(
                id="hold-all-orders",
                when={"field": "order.quantity", "op": "gt", "value": 0.0},
                action="HOLD_FOR_APPROVAL",
                reason_code="HOLD_EVERYTHING_FOR_HUMAN",
            )
        ]
    )
    rep_hold = prove_policy_smt(hold_catchall)
    t5_hold = _by_id(rep_hold)["SMT-05"]
    assert rep_hold.passed is True
    assert t5_hold.passed is True
    assert t5_hold.solver_result == "sat"

    # 3. String-case parity: asset_class="etf" vs "ETF" agrees 100% between Python and Z3
    etf_policy = RiskPolicy(
        allowed_asset_classes=["etf"],
        composable_rules=[
            ClearFillsRule(
                id="hold-cad-etf",
                when={
                    "all": [
                        {"field": "order.asset_class", "op": "eq", "value": "ETF"},
                        {"field": "instrument.currency", "op": "eq", "value": "cad"},
                    ]
                },
                action="HOLD_FOR_APPROVAL",
                reason_code="HOLD_CAD_ETF",
            )
        ],
    )
    rep_case = prove_policy_smt(etf_policy)
    assert rep_case.passed is True

    # Verify Python == Z3 ground for mixed-case inputs ("  etf " / "CAD")
    from clearfills_firewall.smt_prover import evaluate_policy_z3_ground

    now_dt = datetime(2026, 6, 16, 14, 30, tzinfo=timezone.utc)
    pf = PortfolioSnapshot(account_id="CASE", nav_usd=100_000.0, cash_usd=100_000.0, timestamp=now_dt)
    prop_etf = TradeProposal(
        agent_id="case-test",
        venue="ibkr",
        symbol="SPY",
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=10,
        limit_price=100.0,
        stop_price=95.0,
        asset_class="etf",
        created_at=now_dt,
    )
    ks = KillSwitch(tmp_path / "ks_case.json")
    ks.initialize_armed(actor="test", reason="case")
    py_dec = evaluate_proposal(prop_etf, pf, etf_policy, ks, rule_context={"instrument": {"currency": "CAD"}}, now=now_dt)
    z3_verdict = evaluate_policy_z3_ground(prop_etf, pf, etf_policy, rule_context={"instrument": {"currency": "CAD"}}, now=now_dt)
    assert py_dec.metrics.get("hold_for_approval") is True
    assert z3_verdict == "HOLD_FOR_APPROVAL"

    # 4. SMT-06 catches sleeve loosening max_risk_per_trade_pct above global
    loose_risk_pol = RiskPolicy(
        max_risk_per_trade_pct=1.0,
        sleeves={"rogue": SleevePolicy(symbols=["NVDA"], max_risk_per_trade_pct=2.5)},
    )
    rep_smt6 = prove_policy_smt(loose_risk_pol)
    t6 = _by_id(rep_smt6)["SMT-06"]
    assert rep_smt6.passed is False
    assert t6.passed is False
    assert t6.solver_result == "sat"
    assert t6.counterexample is not None
    assert t6.counterexample["order"]["symbol"] == "NVDA"


def test_smt_reducing_exits_and_kill_switch_relaxation_parity() -> None:
    from clearfills_firewall.policy_bounds import loosened_fields

    # 1. Identical exit-enabled candidate & baseline pass ALL 6 theorems (SMT-01..06)
    exit_pol = RiskPolicy(
        allow_market_orders=False,
        max_order_notional_usd=50_000.0,
        allow_market_orders_for_reducing_exits=True,
        exempt_reducing_exits_from_notional_cap=True,
        allow_reducing_exits_when_kill_switch_tripped=True,
    )
    rep_ident = prove_policy_smt(exit_pol, baseline_policy=exit_pol)
    by_id_ident = _by_id(rep_ident)
    assert rep_ident.passed is True
    assert by_id_ident["SMT-01"].passed is True
    assert by_id_ident["SMT-01"].solver_result == "unsat"
    assert by_id_ident["SMT-02"].passed is True
    assert by_id_ident["SMT-02"].solver_result == "unsat"
    assert by_id_ident["SMT-04"].passed is True
    assert by_id_ident["SMT-04"].solver_result == "unsat"

    # 2. Kill-switch-only relaxation (False -> True) is rejected by BOTH structural diff and SMT-04
    base_strict = RiskPolicy(allow_reducing_exits_when_kill_switch_tripped=False)
    cand_ks_loose = RiskPolicy(allow_reducing_exits_when_kill_switch_tripped=True)
    structural_issues = loosened_fields(
        base_strict.model_dump(mode="json"),
        cand_ks_loose.model_dump(mode="json"),
    )
    assert any("allow_reducing_exits_when_kill_switch_tripped" in msg for msg in structural_issues)

    rep_ks = prove_policy_smt(cand_ks_loose, baseline_policy=base_strict)
    t4_ks = _by_id(rep_ks)["SMT-04"]
    assert rep_ks.passed is False
    assert t4_ks.passed is False
    assert t4_ks.solver_result == "sat"
    assert t4_ks.counterexample is not None
    assert t4_ks.counterexample["context"]["kill_switch_tripped"] is True

    # 3. Enabling reducing-exit market orders or notional cap exemption vs strict baseline fails SMT-04
    rep_mkt_exit = prove_policy_smt(
        RiskPolicy(allow_market_orders_for_reducing_exits=True),
        baseline_policy=base_strict,
    )
    assert _by_id(rep_mkt_exit)["SMT-04"].passed is False
    assert _by_id(rep_mkt_exit)["SMT-04"].solver_result == "sat"

    rep_notional_exit = prove_policy_smt(
        RiskPolicy(exempt_reducing_exits_from_notional_cap=True),
        baseline_policy=base_strict,
    )
    assert _by_id(rep_notional_exit)["SMT-04"].passed is False
    assert _by_id(rep_notional_exit)["SMT-04"].solver_result == "sat"
