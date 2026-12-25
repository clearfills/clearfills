"""Z3 SMT formal verifier for declarative ClearFills RiskPolicy & clearfills.rule/v1 ASTs."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any, Literal, Mapping, Optional

from pydantic import BaseModel, ConfigDict

from .models import (
    FUTURES_MULTIPLIERS,
    OrderType,
    PortfolioSnapshot,
    Side,
    TradeProposal,
    VenueType,
    contract_multiplier_for,
    resolve_reference_price,
)
from .policy import (
    _CANADIAN_EXCHANGE_SUFFIXES,
    _ET,
    _compute_effective_portfolio_heat_pct,
    _position_risk_usd,
    _resolve_quote_timestamp,
    RiskPolicy,
    SleevePolicy,
)
from .rule_ast import ClearFillsRule, CompositeNode, PredicateNode, RuleNode, _lookup_context

SMT_PROOF_SCOPE = (
    "Formal Z3 SMT proof covers declarative RiskPolicy bounds and clearfills.rule/v1 AST "
    "constraints under the 3-valued verdict lattice (ALLOW < HOLD_FOR_APPROVAL < VETO); "
    "imperative runtime/broker checks are verified by unit and property tests."
)


def is_z3_available() -> bool:
    """Return True if optional `z3-solver` (`import z3`) is available."""
    try:
        import z3  # noqa: F401
    except ImportError:
        return False
    return True


def _require_z3() -> Any:
    try:
        import z3
    except ImportError as exc:  # pragma: no cover - optional extra
        raise ImportError(
            "z3-solver is required for SMT formal verification. Install with: pip install 'clearfills[smt]'"
        ) from exc
    return z3


class SMTTheoremResult(BaseModel):
    """Result of a single Z3 SMT formal theorem verification."""

    model_config = ConfigDict(extra="forbid")

    id: Literal["SMT-01", "SMT-02", "SMT-03", "SMT-04", "SMT-05", "SMT-06"]
    name: str
    goal: Literal["unsat", "sat"]
    solver_result: Literal["unsat", "sat", "unknown", "skipped"]
    passed: bool
    detail: str
    elapsed_ms: float = 0.0
    counterexample: Optional[dict[str, Any]] = None
    witness: Optional[dict[str, Any]] = None


class SMTProofReport(BaseModel):
    """Aggregate Z3 SMT formal proof report for a RiskPolicy (and optional baseline)."""

    model_config = ConfigDict(extra="forbid")

    proof_mode: Literal["z3_smt_formal_proof"] = "z3_smt_formal_proof"
    z3_version: str
    proof_scope: str = SMT_PROOF_SCOPE
    passed: bool
    theorems_passed: int
    theorems_total: int
    elapsed_ms: float
    theorems: list[SMTTheoremResult]


@dataclass(frozen=True)
class PolicyVerdictFormulas:
    """Three-valued SMT verdict encoding matching ALLOW < HOLD_FOR_APPROVAL < VETO."""

    allows: Any
    not_vetoed: Any
    held: Any
    core_ok: Any
    veto_rules_hit: Any
    hold_rules_hit: Any
    meta: dict[str, Any]


@dataclass
class _SymbolicState:
    """Symbolic Z3 variables modeling an arbitrary (TradeProposal, PortfolioSnapshot, rule_context)."""

    domain: Any
    symbol: Any
    side: Any
    venue: Any
    venue_type: Any
    order_type: Any
    quantity: Any
    has_limit_price: Any
    limit_price: Any
    has_ref_price: Any
    ref_price: Any
    has_stop_price: Any
    stop_price: Any
    has_target_price: Any
    target_price: Any
    confidence: Any
    has_ctx_notional: Any
    ctx_notional: Any
    mult: Any
    has_notional: Any
    notional_usd: Any
    sizing_price: Any

    nav_usd: Any
    cash_usd: Any
    held_qty: Any
    held_notional_usd: Any
    other_gross_exposure_usd: Any
    gross_exposure_usd: Any
    gross_exposure_pct: Any
    other_signed_mv_usd: Any
    held_signed_mv_usd: Any
    signed_mv_usd: Any
    other_pm_exposure_usd: Any
    existing_pm_exposure_usd: Any
    pending_buy_usd: Any
    pending_sym_notional: Any
    pending_gross_usd: Any
    position_weight_pct: Any
    open_position_count: Any
    daily_pnl_usd: Any
    has_day_start_equity: Any
    day_start_equity_usd: Any
    day_start_session_valid: Any
    day_pnl_pct: Any
    session_entries: Any
    daily_cum_notional_usd: Any
    recent_orders_1m: Any
    stopped_or_pm_heat_usd: Any
    unstopped_equity_mv_usd: Any

    is_last_session_of_week: Any
    is_early_close: Any
    mins_before_early_close: Any
    eval_et_minutes: Any
    eval_year: Any
    eval_month: Any
    eval_day: Any
    eval_date_yyyymmdd: Any
    heartbeat_ok: Any
    kill_switch_tripped: Any
    kill_switch_corrupt: Any

    has_signal_score: Any
    signal_score: Any
    has_asset_class: Any
    asset_class: Any
    ctx_has_asset_class: Any
    ctx_asset_class: Any
    eff_has_asset_class: Any
    eff_asset_class: Any
    has_listing_country: Any
    listing_country: Any
    ctx_has_domicile: Any
    ctx_domicile: Any
    eff_has_domicile: Any
    eff_domicile: Any
    ctx_has_currency: Any
    ctx_currency: Any
    eff_has_currency: Any
    eff_currency: Any
    has_yield_pct: Any
    yield_pct: Any
    has_time_in_force: Any
    time_in_force: Any
    has_outside_rth: Any
    outside_rth: Any
    has_equity_peak: Any
    equity_peak_usd: Any
    has_equity_snapshot: Any
    equity_snapshot_age_seconds: Any
    synced_equity_usd: Any
    day_hwm_equity_usd: Any
    has_quote_timestamp: Any
    quote_age_seconds: Any
    has_synced_net_exposure: Any
    synced_net_exposure_usd: Any
    has_recent_trade_wins: Any
    consecutive_losses: Any
    has_data_as_of: Any
    stale_bars_age: Any
    has_sector: Any
    sector_positions: Any
    has_measured_kelly: Any
    measured_win_rate: Any
    measured_payoff_ratio: Any
    pf_recent_loss_sale: Any
    tax_superficial_loss_risk: Any
    corr_buckets: dict[float, Any]


def _real(z3: Any, value: float) -> Any:
    return z3.RealVal(repr(float(value)))


def _z3_occ_re(z3: Any) -> Any:
    az = z3.Range("A", "Z")
    d = z3.Range("0", "9")
    return z3.Concat(
        az,
        z3.Option(az),
        z3.Option(az),
        z3.Option(az),
        z3.Option(az),
        z3.Option(az),
        d,
        d,
        d,
        d,
        d,
        d,
        z3.Union(z3.Re("C"), z3.Re("P")),
        d,
        d,
        d,
        d,
        d,
        d,
        d,
        d,
    )


def _z3_futures_mult_expr(z3: Any, symbol: Any) -> Any:
    d = z3.Range("0", "9")
    month_code = z3.Union(*(z3.Re(ch) for ch in "FGHJKMNQUVXZ"))
    d1_4 = z3.Concat(d, z3.Option(d), z3.Option(d), z3.Option(d))
    upper_tail = z3.Star(
        z3.Union(z3.Range("A", "Z"), d, z3.Re("-"), z3.Re("_"), z3.Re("/"), z3.Re("="), z3.Re("."))
    )
    tail_re = z3.Union(
        z3.Re(""),
        z3.Concat(month_code, d1_4),
        z3.Re("=F"),
        z3.Concat(z3.Union(z3.Re("-"), z3.Re("_"), z3.Re("/")), upper_tail),
        z3.Plus(d),
    )
    expr = z3.RealVal(1)
    for root, mult in sorted(FUTURES_MULTIPLIERS.items(), key=lambda kv: (len(kv[0]), kv[0])):
        pat_re = z3.Concat(z3.Re(root), tail_re)
        expr = z3.If(z3.InRe(symbol, pat_re), _real(z3, mult), expr)
    return expr


def _iter_rule_predicates(node: RuleNode) -> list[PredicateNode]:
    """Yield every `PredicateNode` inside a `RuleNode` AST."""
    preds: list[PredicateNode] = []

    def _walk(cur: RuleNode) -> None:
        if isinstance(cur, PredicateNode):
            preds.append(cur)
        elif isinstance(cur, CompositeNode):
            if cur.all:
                for ch in cur.all:
                    _walk(ch)
            elif cur.any:
                for ch in cur.any:
                    _walk(ch)
            elif cur.not_ is not None:
                _walk(cur.not_)

    _walk(node)
    return preds


def _collect_referenced_optional_fields(policies: list[RiskPolicy]) -> set[str]:
    """Return optional string fields actually referenced across `policies` or their AST rules."""
    refs: set[str] = set()
    for pol in policies:
        if pol.allowed_asset_classes is not None:
            refs.add("order.asset_class")
        if pol.allowed_listing_countries is not None:
            refs.add("order.listing_country")
        if pol.require_day_time_in_force:
            refs.add("order.time_in_force")
        for r in pol.composable_rules:
            for pred in _iter_rule_predicates(r.when):
                refs.add(pred.field)
    return refs


def _build_symbolic_state(
    z3: Any,
    policies: list[RiskPolicy],
    *,
    concrete_mult: Optional[float] = None,
    allow_symbolic_kill_switch: Optional[bool] = None,
) -> _SymbolicState:
    _ASCII_LOWER = "abcdefghijklmnopqrstuvwxyz"
    _ASCII_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    _WHITESPACE_CHARS = (" ", "\t", "\n", "\r")

    symbol = z3.String("order_symbol")
    side = z3.String("order_side")
    venue = z3.String("order_venue")
    venue_type = z3.String("order_venue_type")
    order_type = z3.String("order_type")
    quantity = z3.Real("order_quantity")
    has_limit_price = z3.Bool("order_has_limit_price")
    limit_price = z3.Real("order_limit_price")
    has_ref_price = z3.Bool("order_has_ref_price")
    ref_price = z3.Real("order_ref_price")
    has_stop_price = z3.Bool("order_has_stop_price")
    stop_price = z3.Real("order_stop_price")
    has_target_price = z3.Bool("order_has_target_price")
    target_price = z3.Real("order_target_price")
    confidence = z3.Real("order_confidence")
    has_ctx_notional = z3.Bool("ctx_has_notional_usd")
    ctx_notional = z3.Real("ctx_notional_usd")

    mult = z3.Real("order_mult")

    is_mkt = order_type == "MARKET"
    ref_slip = ref_price * _real(z3, 1.01)
    sizing_price = z3.Real("order_sizing_price")
    has_sizing_price = z3.If(is_mkt, z3.Or(has_limit_price, has_ref_price), has_limit_price)
    has_notional = z3.Or(has_sizing_price, has_ctx_notional)
    notional_usd = z3.Real("order_notional_usd")

    nav_usd = z3.Real("pf_nav_usd")
    cash_usd = z3.Real("pf_cash_usd")
    held_qty = z3.Real("pf_held_qty")
    held_notional_usd = z3.Real("pf_held_notional_usd")
    other_gross_exposure_usd = z3.Real("pf_other_gross_exposure_usd")
    gross_exposure_usd = held_notional_usd + other_gross_exposure_usd
    gross_exposure_pct = z3.Real("pf_gross_exposure_pct")
    other_signed_mv_usd = z3.Real("pf_other_signed_mv_usd")
    held_signed_mv_usd = z3.If(held_qty >= 0, held_notional_usd, -held_notional_usd)
    signed_mv_usd = held_signed_mv_usd + other_signed_mv_usd
    other_pm_exposure_usd = z3.Real("pf_other_pm_exposure_usd")
    this_is_pm_pos = z3.Or(
        venue_type == "PREDICTION_MARKET",
        venue == "kalshi",
        venue == "polymarket",
    )
    existing_pm_exposure_usd = other_pm_exposure_usd + z3.If(this_is_pm_pos, held_notional_usd, z3.RealVal(0))
    pending_buy_usd = z3.Real("pf_pending_buy_usd")
    pending_sym_notional = z3.Real("pf_pending_sym_notional")
    pending_gross_usd = z3.Real("pf_pending_gross_usd")

    position_weight_pct = z3.Real("pf_position_weight_pct")
    delta_usd = z3.If(has_notional, z3.If(side == "BUY", notional_usd, -notional_usd), z3.RealVal(0))
    proj_sym_signed = held_signed_mv_usd + delta_usd
    abs_proj_sym_signed = z3.If(proj_sym_signed >= 0, proj_sym_signed, -proj_sym_signed)

    open_position_count = z3.Int("pf_open_position_count")
    daily_pnl_usd = z3.Real("pf_daily_pnl_usd")
    has_day_start_equity = z3.Bool("pf_has_day_start_equity")
    day_start_equity_usd = z3.Real("pf_day_start_equity_usd")
    day_start_session_valid = z3.Bool("pf_day_start_session_valid")
    raw_day_pnl_pct = z3.Real("pf_raw_day_pnl_pct")
    day_start_pnl_pct = z3.Real("pf_day_start_pnl_pct")
    day_pnl_pct = z3.If(
        z3.Not(has_day_start_equity),
        raw_day_pnl_pct,
        z3.If(
            daily_pnl_usd == 0,
            day_start_pnl_pct,
            z3.If(raw_day_pnl_pct <= day_start_pnl_pct, raw_day_pnl_pct, day_start_pnl_pct),
        ),
    )

    session_entries = z3.Int("pf_session_entries")
    daily_cum_notional_usd = z3.Real("rt_daily_cum_notional_usd")
    recent_orders_1m = z3.Int("rt_recent_orders_1m")
    stopped_or_pm_heat_usd = z3.Real("pf_stopped_or_pm_heat_usd")
    unstopped_equity_mv_usd = z3.Real("pf_unstopped_equity_mv_usd")

    is_last_session_of_week = z3.Bool("cal_is_last_session_of_week")
    is_early_close = z3.Bool("cal_is_early_close")
    mins_before_early_close = z3.Int("cal_mins_before_early_close")
    eval_et_minutes = z3.Int("cal_eval_et_minutes")
    eval_year = z3.Int("cal_eval_year")
    eval_month = z3.Int("cal_eval_month")
    eval_day = z3.Int("cal_eval_day")
    eval_date_yyyymmdd = eval_year * 10000 + eval_month * 100 + eval_day
    heartbeat_ok = z3.Bool("rt_heartbeat_ok")
    kill_switch_tripped = z3.Bool("rt_kill_switch_tripped")
    kill_switch_corrupt = z3.Bool("rt_kill_switch_corrupt")

    has_signal_score = z3.Bool("order_has_signal_score")
    signal_score = z3.Real("order_signal_score")
    has_asset_class = z3.Bool("order_has_asset_class")
    asset_class = z3.String("order_asset_class")
    ctx_has_asset_class = z3.Bool("ctx_has_asset_class")
    ctx_asset_class = z3.String("ctx_asset_class")
    eff_has_asset_class = z3.Or(has_asset_class, ctx_has_asset_class)
    eff_asset_class = z3.If(has_asset_class, asset_class, ctx_asset_class)

    has_listing_country = z3.Bool("order_has_listing_country")
    listing_country = z3.String("order_listing_country")
    ctx_has_domicile = z3.Bool("ctx_has_domicile")
    ctx_domicile = z3.String("ctx_domicile")
    eff_has_domicile = z3.Or(ctx_has_domicile, has_listing_country)
    eff_domicile = z3.If(ctx_has_domicile, ctx_domicile, listing_country)

    referenced = _collect_referenced_optional_fields(policies)

    if "instrument.currency" in referenced:
        is_ca_suffix = z3.Or(
            *[z3.SuffixOf(z3.StringVal(sfx), symbol) for sfx in _CANADIAN_EXCHANGE_SUFFIXES]
        )
    else:
        is_ca_suffix = z3.BoolVal(False)
    ctx_has_currency = z3.Bool("ctx_has_currency")
    ctx_currency = z3.String("ctx_currency")
    eff_has_currency = z3.Or(ctx_has_currency, is_ca_suffix)
    eff_currency = z3.If(
        ctx_has_currency,
        ctx_currency,
        z3.If(is_ca_suffix, z3.StringVal("CAD"), z3.StringVal("")),
    )

    has_yield_pct = z3.Bool("ctx_has_yield_pct")
    yield_pct = z3.Real("ctx_yield_pct")
    has_time_in_force = z3.Bool("order_has_tif")
    time_in_force = z3.String("order_tif")
    has_outside_rth = z3.Bool("order_has_outside_rth")
    outside_rth = z3.Bool("order_outside_rth")
    has_equity_peak = z3.Bool("pf_has_equity_peak")
    equity_peak_usd = z3.Real("pf_equity_peak_usd")
    has_equity_snapshot = z3.Bool("pf_has_equity_snapshot")
    equity_snapshot_age_seconds = z3.Real("pf_equity_snapshot_age_seconds")
    synced_equity_usd = z3.Real("pf_synced_equity_usd")
    day_hwm_equity_usd = z3.Real("pf_day_hwm_equity_usd")
    has_quote_timestamp = z3.Bool("order_has_quote_timestamp")
    quote_age_seconds = z3.Real("order_quote_age_seconds")
    has_synced_net_exposure = z3.Bool("pf_has_synced_net_exposure")
    synced_net_exposure_usd = z3.Real("pf_synced_net_exposure_usd")
    has_recent_trade_wins = z3.Bool("pf_has_recent_trade_wins")
    consecutive_losses = z3.Int("pf_consecutive_losses")
    has_data_as_of = z3.Bool("order_has_data_as_of")
    stale_bars_age = z3.Int("order_stale_bars_age")
    has_sector = z3.Bool("order_has_sector")
    sector_positions = z3.Int("pf_sector_positions")
    has_measured_kelly = z3.Bool("pf_has_measured_kelly")
    measured_win_rate = z3.Real("pf_measured_win_rate")
    measured_payoff_ratio = z3.Real("pf_measured_payoff_ratio")
    pf_recent_loss_sale = z3.Bool("pf_recent_loss_sale")
    tax_superficial_loss_risk = z3.Bool("tax_superficial_loss_risk")

    corr_thresholds = sorted(
        {float(p.correlation_merge_threshold) for p in policies if p.correlation_merge_threshold is not None}
    )
    corr_buckets: dict[float, Any] = {
        th: z3.Real(f"pf_corr_risk_bucket_{i}") for i, th in enumerate(corr_thresholds)
    }

    def _upper_no_lower_ws(var: Any, present: Any) -> list[Any]:
        checks = [
            z3.Implies(present, z3.Length(var) >= 1),
            *[z3.Implies(present, z3.Not(z3.Contains(var, z3.StringVal(ch)))) for ch in _ASCII_LOWER],
            *[z3.Implies(present, z3.Not(z3.Contains(var, z3.StringVal(ws)))) for ws in _WHITESPACE_CHARS],
        ]
        return checks

    optional_str_constraints: list[Any] = []
    if "order.asset_class" in referenced:
        optional_str_constraints.extend(_upper_no_lower_ws(asset_class, has_asset_class))
        optional_str_constraints.extend(_upper_no_lower_ws(ctx_asset_class, ctx_has_asset_class))
    else:
        optional_str_constraints.append(z3.Implies(has_asset_class, z3.Length(asset_class) >= 1))
        optional_str_constraints.append(z3.Implies(ctx_has_asset_class, z3.Length(ctx_asset_class) >= 1))

    if "order.listing_country" in referenced or "instrument.domicile" in referenced:
        optional_str_constraints.extend(_upper_no_lower_ws(listing_country, has_listing_country))
        optional_str_constraints.extend(_upper_no_lower_ws(ctx_domicile, ctx_has_domicile))
    else:
        optional_str_constraints.append(z3.Implies(has_listing_country, z3.Length(listing_country) >= 1))
        optional_str_constraints.append(z3.Implies(ctx_has_domicile, z3.Length(ctx_domicile) >= 1))

    if "instrument.currency" in referenced:
        optional_str_constraints.extend(_upper_no_lower_ws(ctx_currency, ctx_has_currency))
    else:
        optional_str_constraints.append(z3.Implies(ctx_has_currency, z3.Length(ctx_currency) >= 1))

    if "order.time_in_force" in referenced:
        optional_str_constraints.extend(_upper_no_lower_ws(time_in_force, has_time_in_force))
    else:
        optional_str_constraints.append(z3.Implies(has_time_in_force, z3.Length(time_in_force) >= 1))

    if concrete_mult is not None:
        mult_constraint = mult == _real(z3, concrete_mult)
    else:
        is_occ = z3.InRe(symbol, _z3_occ_re(z3))
        fut_mult = _z3_futures_mult_expr(z3, symbol)
        mult_constraint = z3.If(
            z3.Or(venue_type == "OPTIONS", is_occ),
            mult == z3.RealVal(100),
            z3.If(venue_type == "FUTURES", mult == fut_mult, mult == z3.RealVal(1)),
        )

    any_ks_exit = (
        allow_symbolic_kill_switch
        if allow_symbolic_kill_switch is not None
        else any(p.allow_reducing_exits_when_kill_switch_tripped for p in policies)
    )
    ks_constraints: list[Any] = [z3.Implies(kill_switch_corrupt, kill_switch_tripped)]
    if not any_ks_exit:
        ks_constraints.extend([z3.Not(kill_switch_tripped), z3.Not(kill_switch_corrupt)])

    constraints = [
        *_upper_no_lower_ws(symbol, z3.BoolVal(True)),
        z3.Or(side == "BUY", side == "SELL"),
        z3.Length(venue) >= 1,
        *[z3.Not(z3.Contains(venue, z3.StringVal(ch))) for ch in _ASCII_UPPER],
        *[z3.Not(z3.Contains(venue, z3.StringVal(ws))) for ws in _WHITESPACE_CHARS],
        *optional_str_constraints,
        z3.Or(
            venue_type == "EQUITY",
            venue_type == "OPTIONS",
            venue_type == "CRYPTO",
            venue_type == "PREDICTION_MARKET",
            venue_type == "FUTURES",
        ),
        z3.Or(order_type == "LIMIT", order_type == "MARKET", order_type == "STOP", order_type == "STOP_LIMIT"),
        mult_constraint,
        sizing_price == z3.If(
            is_mkt,
            z3.If(
                has_ref_price,
                z3.If(z3.And(has_limit_price, limit_price > ref_slip), limit_price, ref_slip),
                limit_price,
            ),
            z3.If(
                z3.And(has_ref_price, ref_price > limit_price),
                ref_price,
                limit_price,
            ),
        ),
        notional_usd == z3.If(
            has_sizing_price,
            quantity * sizing_price * mult,
            z3.If(has_ctx_notional, ctx_notional, z3.RealVal(0)),
        ),
        quantity > 0,
        z3.Implies(has_limit_price, limit_price > 0),
        z3.Implies(has_ref_price, ref_price > 0),
        z3.Implies(held_qty != 0, has_ref_price),
        z3.Implies(has_stop_price, stop_price > 0),
        z3.Implies(has_target_price, target_price > 0),
        confidence >= 0,
        confidence <= 1,
        z3.Implies(has_ctx_notional, ctx_notional > 0),
        nav_usd > 0,
        cash_usd >= 0,
        held_notional_usd >= 0,
        z3.Implies(held_qty == 0, held_notional_usd == 0),
        z3.Implies(held_qty != 0, held_notional_usd > 0),
        other_gross_exposure_usd >= 0,
        gross_exposure_pct * nav_usd == gross_exposure_usd * 100,
        other_signed_mv_usd >= -other_gross_exposure_usd,
        other_signed_mv_usd <= other_gross_exposure_usd,
        other_pm_exposure_usd >= 0,
        other_pm_exposure_usd <= other_gross_exposure_usd,
        pending_buy_usd >= 0,
        pending_sym_notional >= 0,
        pending_gross_usd >= 0,
        pending_gross_usd >= pending_sym_notional,
        position_weight_pct * nav_usd == abs_proj_sym_signed * 100,
        open_position_count >= 0,
        z3.Implies(held_qty != 0, open_position_count >= 1),
        z3.Implies(other_gross_exposure_usd > 0, open_position_count >= 1),
        z3.Implies(has_day_start_equity, day_start_equity_usd > 0),
        raw_day_pnl_pct * nav_usd == daily_pnl_usd * 100,
        z3.Implies(has_day_start_equity, day_start_pnl_pct * day_start_equity_usd == (nav_usd - day_start_equity_usd) * 100),
        session_entries >= 0,
        daily_cum_notional_usd >= 0,
        recent_orders_1m >= 0,
        stopped_or_pm_heat_usd >= 0,
        unstopped_equity_mv_usd >= 0,
        unstopped_equity_mv_usd <= gross_exposure_usd,
        eval_et_minutes >= 0,
        eval_et_minutes < 1440,
        eval_year >= 2000,
        eval_year <= 2100,
        eval_month >= 1,
        eval_month <= 12,
        eval_day >= 1,
        z3.If(
            eval_month == 2,
            eval_day <= 29,
            z3.If(
                z3.Or(eval_month == 4, eval_month == 6, eval_month == 9, eval_month == 11),
                eval_day <= 30,
                eval_day <= 31,
            ),
        ),
        mins_before_early_close >= -720,
        mins_before_early_close <= 720,
        z3.Implies(has_equity_peak, equity_peak_usd > 0),
        z3.Implies(has_equity_snapshot, z3.And(synced_equity_usd > 0, day_hwm_equity_usd > 0)),
        consecutive_losses >= 0,
        stale_bars_age >= 0,
        sector_positions >= 0,
        measured_win_rate >= 0,
        measured_win_rate <= 1,
        measured_payoff_ratio > 0,
        *ks_constraints,
        z3.Implies(z3.And(pf_recent_loss_sale, side == "BUY"), tax_superficial_loss_risk),
    ]
    for bucket in corr_buckets.values():
        constraints.append(bucket >= 0)
        constraints.append(z3.Implies(open_position_count == 0, bucket == 0))

    return _SymbolicState(
        domain=z3.And(*constraints),
        symbol=symbol,
        side=side,
        venue=venue,
        venue_type=venue_type,
        order_type=order_type,
        quantity=quantity,
        has_limit_price=has_limit_price,
        limit_price=limit_price,
        has_ref_price=has_ref_price,
        ref_price=ref_price,
        has_stop_price=has_stop_price,
        stop_price=stop_price,
        has_target_price=has_target_price,
        target_price=target_price,
        confidence=confidence,
        has_ctx_notional=has_ctx_notional,
        ctx_notional=ctx_notional,
        mult=mult,
        has_notional=has_notional,
        notional_usd=notional_usd,
        sizing_price=sizing_price,
        nav_usd=nav_usd,
        cash_usd=cash_usd,
        held_qty=held_qty,
        held_notional_usd=held_notional_usd,
        other_gross_exposure_usd=other_gross_exposure_usd,
        gross_exposure_usd=gross_exposure_usd,
        gross_exposure_pct=gross_exposure_pct,
        other_signed_mv_usd=other_signed_mv_usd,
        held_signed_mv_usd=held_signed_mv_usd,
        signed_mv_usd=signed_mv_usd,
        other_pm_exposure_usd=other_pm_exposure_usd,
        existing_pm_exposure_usd=existing_pm_exposure_usd,
        pending_buy_usd=pending_buy_usd,
        pending_sym_notional=pending_sym_notional,
        pending_gross_usd=pending_gross_usd,
        position_weight_pct=position_weight_pct,
        open_position_count=open_position_count,
        daily_pnl_usd=daily_pnl_usd,
        has_day_start_equity=has_day_start_equity,
        day_start_equity_usd=day_start_equity_usd,
        day_start_session_valid=day_start_session_valid,
        day_pnl_pct=day_pnl_pct,
        session_entries=session_entries,
        daily_cum_notional_usd=daily_cum_notional_usd,
        recent_orders_1m=recent_orders_1m,
        stopped_or_pm_heat_usd=stopped_or_pm_heat_usd,
        unstopped_equity_mv_usd=unstopped_equity_mv_usd,
        is_last_session_of_week=is_last_session_of_week,
        is_early_close=is_early_close,
        mins_before_early_close=mins_before_early_close,
        eval_et_minutes=eval_et_minutes,
        eval_date_yyyymmdd=eval_date_yyyymmdd,
        eval_year=eval_year,
        eval_month=eval_month,
        eval_day=eval_day,
        heartbeat_ok=heartbeat_ok,
        kill_switch_tripped=kill_switch_tripped,
        kill_switch_corrupt=kill_switch_corrupt,
        has_signal_score=has_signal_score,
        signal_score=signal_score,
        has_asset_class=has_asset_class,
        asset_class=asset_class,
        ctx_has_asset_class=ctx_has_asset_class,
        ctx_asset_class=ctx_asset_class,
        eff_has_asset_class=eff_has_asset_class,
        eff_asset_class=eff_asset_class,
        has_listing_country=has_listing_country,
        listing_country=listing_country,
        ctx_has_domicile=ctx_has_domicile,
        ctx_domicile=ctx_domicile,
        eff_has_domicile=eff_has_domicile,
        eff_domicile=eff_domicile,
        ctx_has_currency=ctx_has_currency,
        ctx_currency=ctx_currency,
        eff_has_currency=eff_has_currency,
        eff_currency=eff_currency,
        has_yield_pct=has_yield_pct,
        yield_pct=yield_pct,
        has_time_in_force=has_time_in_force,
        time_in_force=time_in_force,
        has_outside_rth=has_outside_rth,
        outside_rth=outside_rth,
        has_equity_peak=has_equity_peak,
        equity_peak_usd=equity_peak_usd,
        has_equity_snapshot=has_equity_snapshot,
        equity_snapshot_age_seconds=equity_snapshot_age_seconds,
        synced_equity_usd=synced_equity_usd,
        day_hwm_equity_usd=day_hwm_equity_usd,
        has_quote_timestamp=has_quote_timestamp,
        quote_age_seconds=quote_age_seconds,
        has_synced_net_exposure=has_synced_net_exposure,
        synced_net_exposure_usd=synced_net_exposure_usd,
        has_recent_trade_wins=has_recent_trade_wins,
        consecutive_losses=consecutive_losses,
        has_data_as_of=has_data_as_of,
        stale_bars_age=stale_bars_age,
        has_sector=has_sector,
        sector_positions=sector_positions,
        has_measured_kelly=has_measured_kelly,
        measured_win_rate=measured_win_rate,
        measured_payoff_ratio=measured_payoff_ratio,
        pf_recent_loss_sale=pf_recent_loss_sale,
        tax_superficial_loss_risk=tax_superficial_loss_risk,
        corr_buckets=corr_buckets,
    )


def _build_sleeve_match_chain(
    z3: Any,
    state: _SymbolicState,
    policy: RiskPolicy,
) -> list[tuple[Any, SleevePolicy]]:
    """Build ordered (matches_sleeve_i, SleevePolicy) predicates matching RiskPolicy.resolve_sleeve."""
    chain: list[tuple[Any, SleevePolicy]] = []
    seen_any: list[Any] = []
    for sleeve in policy.sleeves.values():
        syms = [s.strip().upper() for s in sleeve.symbols if isinstance(s, str) and s.strip()]
        raw_match = z3.Or(*[state.symbol == z3.StringVal(s) for s in syms]) if syms else z3.BoolVal(False)
        exclusive_match = z3.And(raw_match, *[z3.Not(prev) for prev in seen_any]) if seen_any else raw_match
        seen_any.append(raw_match)
        chain.append((exclusive_match, sleeve))
    return chain


def _resolve_sleeve_attr(
    z3: Any,
    chain: list[tuple[Any, SleevePolicy]],
    attr: str,
    default_val: Any,
    *,
    kind: Literal["bool", "real", "optional_real"],
) -> Any:
    """Resolve an effective policy setting across sleeves using nested Z3 If expressions."""

    def _lit(v: Any) -> Any:
        if kind == "bool":
            return z3.BoolVal(bool(v))
        if v is None:
            return z3.RealVal(0)
        return _real(z3, float(v))

    expr = _lit(default_val)
    for match_cond, sleeve in reversed(chain):
        ov = getattr(sleeve, attr)
        if ov is not None:
            expr = z3.If(match_cond, _lit(ov), expr)
    return expr


def _resolve_optional_sleeve_has_cap(
    z3: Any,
    chain: list[tuple[Any, SleevePolicy]],
    attr: str,
    default_val: Optional[float],
) -> Any:
    expr = z3.BoolVal(default_val is not None)
    for match_cond, sleeve in reversed(chain):
        ov = getattr(sleeve, attr)
        if ov is not None:
            expr = z3.If(match_cond, z3.BoolVal(True), expr)
    return expr


def _translate_predicate(z3: Any, pred: PredicateNode, state: _SymbolicState) -> Any:
    """Translate a single clearfills.rule/v1 PredicateNode into a Z3 boolean formula."""
    field = pred.field
    op = pred.op
    rhs = pred.value

    str_upper_fields: dict[str, tuple[Any, Any]] = {
        "order.symbol": (z3.BoolVal(True), state.symbol),
        "order.side": (z3.BoolVal(True), state.side),
        "order.order_type": (z3.BoolVal(True), state.order_type),
        "order.asset_class": (state.eff_has_asset_class, state.eff_asset_class),
        "instrument.domicile": (state.eff_has_domicile, state.eff_domicile),
        "instrument.currency": (state.eff_has_currency, state.eff_currency),
    }
    str_lower_fields: dict[str, tuple[Any, Any]] = {
        "order.venue": (z3.BoolVal(True), state.venue),
    }
    num_fields: dict[str, tuple[Any, Any]] = {
        "order.notional_usd": (state.has_notional, state.notional_usd),
        "order.quantity": (z3.BoolVal(True), state.quantity),
        "order.limit_price": (state.has_limit_price, state.limit_price),
        "order.stop_price": (state.has_stop_price, state.stop_price),
        "portfolio.nav_usd": (z3.BoolVal(True), state.nav_usd),
        "portfolio.cash_usd": (z3.BoolVal(True), state.cash_usd),
        "portfolio.gross_exposure_pct": (z3.BoolVal(True), state.gross_exposure_pct),
        "portfolio.position_weight_pct": (z3.BoolVal(True), state.position_weight_pct),
        "portfolio.day_pnl_pct": (z3.BoolVal(True), state.day_pnl_pct),
        "instrument.yield_pct": (state.has_yield_pct, state.yield_pct),
    }

    def _eq_item(item: Any) -> Any:
        if field in str_upper_fields:
            has_v, var = str_upper_fields[field]
            if item is None:
                return z3.Not(has_v)
            if isinstance(item, str):
                return z3.And(has_v, var == z3.StringVal(item.strip().upper()))
            return z3.BoolVal(False)
        if field in str_lower_fields:
            has_v, var = str_lower_fields[field]
            if item is None:
                return z3.Not(has_v)
            if isinstance(item, str):
                return z3.And(has_v, var == z3.StringVal(item.strip().lower()))
            return z3.BoolVal(False)
        if field in num_fields:
            has_v, var = num_fields[field]
            if item is None:
                return z3.Not(has_v)
            if isinstance(item, (int, float)) and not isinstance(item, bool):
                return z3.And(has_v, var == _real(z3, float(item)))
            return z3.BoolVal(False)
        if field == "tax.superficial_loss_risk":
            if isinstance(item, bool):
                return state.tax_superficial_loss_risk if item else z3.Not(state.tax_superficial_loss_risk)
            return z3.BoolVal(False)
        return z3.BoolVal(False)

    if op == "eq":
        return _eq_item(rhs)
    if op == "ne":
        return z3.Not(_eq_item(rhs))
    if op in ("gt", "gte", "lt", "lte"):
        if field not in num_fields or isinstance(rhs, bool) or not isinstance(rhs, (int, float)):
            return z3.BoolVal(False)
        has_v, var = num_fields[field]
        rv = _real(z3, float(rhs))
        if op == "gt":
            return z3.And(has_v, var > rv)
        if op == "gte":
            return z3.And(has_v, var >= rv)
        if op == "lt":
            return z3.And(has_v, var < rv)
        return z3.And(has_v, var <= rv)
    if op == "in":
        if not isinstance(rhs, list) or not rhs:
            return z3.BoolVal(False)
        return z3.Or(*[_eq_item(item) for item in rhs])
    if op == "not_in":
        if not isinstance(rhs, list):
            return z3.BoolVal(False)
        if not rhs:
            return z3.BoolVal(True)
        return z3.And(*[z3.Not(_eq_item(item)) for item in rhs])
    if op == "contains":
        if not isinstance(rhs, str):
            return z3.BoolVal(False)
        if field in str_upper_fields:
            has_v, var = str_upper_fields[field]
            return z3.And(has_v, z3.Contains(var, z3.StringVal(rhs.strip().upper())))
        if field in str_lower_fields:
            has_v, var = str_lower_fields[field]
            return z3.And(has_v, z3.Contains(var, z3.StringVal(rhs.strip().lower())))
        return z3.BoolVal(False)
    return z3.BoolVal(False)


def _translate_rule_node(z3: Any, node: RuleNode, state: _SymbolicState) -> Any:
    if isinstance(node, PredicateNode):
        return _translate_predicate(z3, node, state)
    assert isinstance(node, CompositeNode)
    if node.all is not None:
        return z3.And(*[_translate_rule_node(z3, ch, state) for ch in node.all])
    if node.any is not None:
        return z3.Or(*[_translate_rule_node(z3, ch, state) for ch in node.any])
    if node.not_ is not None:
        return z3.Not(_translate_rule_node(z3, node.not_, state))
    return z3.BoolVal(False)


def _parse_hhmm_minutes(raw: Optional[str]) -> Optional[int]:
    if not raw or not isinstance(raw, str):
        return None
    try:
        hh_s, mm_s = raw.strip().split(":", 1)
        hh, mm = int(hh_s), int(mm_s)
        if 0 <= hh < 24 and 0 <= mm < 60:
            return hh * 60 + mm
    except ValueError:
        return None
    return None


def _parse_date_yyyymmdd(raw: Any) -> Optional[int]:
    if isinstance(raw, date):
        return raw.year * 10000 + raw.month * 100 + raw.day
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = date.fromisoformat(raw.strip())
        return parsed.year * 10000 + parsed.month * 100 + parsed.day
    except ValueError:
        return None


def encode_policy_verdict(
    z3: Any,
    state: _SymbolicState,
    policy: RiskPolicy,
    *,
    include_composable_rules: bool = True,
) -> PolicyVerdictFormulas:
    """Encode RiskPolicy bounds + clearfills.rule/v1 AST into the 3-valued verdict lattice."""
    chain = _build_sleeve_match_chain(z3, state, policy)

    eff_require_stop = _resolve_sleeve_attr(z3, chain, "require_stop_loss", policy.require_stop_loss, kind="bool")
    eff_max_notional = _resolve_sleeve_attr(z3, chain, "max_order_notional_usd", policy.max_order_notional_usd, kind="real")
    eff_max_risk_pct = _resolve_sleeve_attr(z3, chain, "max_risk_per_trade_pct", policy.max_risk_per_trade_pct, kind="real")
    eff_max_heat_pct = _resolve_sleeve_attr(z3, chain, "max_total_heat_pct", policy.max_total_heat_pct, kind="real")
    eff_has_max_gross = _resolve_optional_sleeve_has_cap(z3, chain, "max_gross_exposure_pct", policy.max_gross_exposure_pct)
    eff_max_gross_pct = _resolve_sleeve_attr(z3, chain, "max_gross_exposure_pct", policy.max_gross_exposure_pct, kind="optional_real")
    eff_max_conc_pct = _resolve_sleeve_attr(z3, chain, "max_position_concentration_pct", policy.max_position_concentration_pct, kind="real")
    eff_max_daily_cum = _resolve_sleeve_attr(
        z3, chain, "max_daily_cumulative_notional_usd", policy.max_daily_cumulative_notional_usd, kind="real"
    )
    eff_allow_shorting = _resolve_sleeve_attr(z3, chain, "allow_shorting", policy.allow_shorting, kind="bool")
    eff_allow_market = _resolve_sleeve_attr(z3, chain, "allow_market_orders", policy.allow_market_orders, kind="bool")
    eff_allow_margin = _resolve_sleeve_attr(z3, chain, "allow_margin", policy.allow_margin, kind="bool")

    exempt_entry_cap = z3.Or(*[m for m, sl in chain if sl.exempt_session_entry_cap]) if any(sl.exempt_session_entry_cap for _, sl in chain) else z3.BoolVal(False)
    exempt_last_session = z3.Or(*[m for m, sl in chain if sl.exempt_last_session_of_week]) if any(sl.exempt_last_session_of_week for _, sl in chain) else z3.BoolVal(False)
    exempt_cutoff = z3.Or(*[m for m, sl in chain if sl.exempt_session_cutoff]) if any(sl.exempt_session_cutoff for _, sl in chain) else z3.BoolVal(False)
    in_stop_exempt_sleeve = z3.Or(*[m for m, sl in chain if sl.require_stop_loss is False]) if any(sl.require_stop_loss is False for _, sl in chain) else z3.BoolVal(False)

    conjuncts: list[Any] = []

    # 2. Venue allowlist
    allowed_venues = [v.strip().lower() for v in policy.allowed_venues if isinstance(v, str) and v.strip()]
    conjuncts.append(z3.Or(*[state.venue == z3.StringVal(v) for v in allowed_venues]) if allowed_venues else z3.BoolVal(False))

    # 3. Blocked & allowed symbols
    blocked_syms = [s.strip().upper() for s in policy.blocked_symbols if isinstance(s, str) and s.strip()]
    for bs in blocked_syms:
        conjuncts.append(state.symbol != z3.StringVal(bs))
    allowed_syms = [s.strip().upper() for s in policy.allowed_symbols if isinstance(s, str) and s.strip()]
    if allowed_syms:
        conjuncts.append(z3.Or(*[state.symbol == z3.StringVal(s) for s in allowed_syms]))

    # 3a. PFIC veto (BUY for US tax persons; sync all 5 Canadian suffixes)
    if policy.is_us_tax_person:
        pfic_syms = [s.strip().upper() for s in policy.pfic_symbols if isinstance(s, str) and s.strip()]
        pfic_hit = [state.symbol == z3.StringVal(s) for s in pfic_syms]
        for sfx in _CANADIAN_EXCHANGE_SUFFIXES:
            pfic_hit.append(z3.SuffixOf(z3.StringVal(sfx), state.symbol))
        conjuncts.append(z3.Implies(state.side == "BUY", z3.Not(z3.Or(*pfic_hit))))

    # 3b-tax. Wash sale / superficial loss (BUY)
    recent_loss_syms = [s.strip().upper() for s in policy.recent_loss_sale_symbols if isinstance(s, str) and s.strip()]
    if recent_loss_syms:
        conjuncts.append(z3.Implies(state.side == "BUY", z3.And(*[state.symbol != z3.StringVal(s) for s in recent_loss_syms])))
    wash_syms = [s.strip().upper() for s in policy.wash_sale_restricted_symbols if isinstance(s, str) and s.strip()]
    if wash_syms:
        conjuncts.append(z3.Implies(state.side == "BUY", z3.And(*[state.symbol != z3.StringVal(s) for s in wash_syms])))
    conjuncts.append(z3.Implies(state.side == "BUY", z3.Not(state.pf_recent_loss_sale)))

    # 3c-compliance. Insider blackout windows
    for win in policy.insider_blackout_windows:
        if not isinstance(win, Mapping):
            continue
        win_sym = str(win.get("symbol", "")).strip().upper()
        sd = _parse_date_yyyymmdd(win.get("start_date"))
        ed = _parse_date_yyyymmdd(win.get("end_date"))
        if win_sym and sd is not None and ed is not None:
            conjuncts.append(
                z3.Not(
                    z3.And(
                        state.symbol == z3.StringVal(win_sym),
                        state.eval_date_yyyymmdd >= sd,
                        state.eval_date_yyyymmdd <= ed,
                    )
                )
            )

    # 4. Unified exposure-reduction / flip predicates (needed by 1, 3b, 4, 5, 6b, 8)
    is_reducing_long = z3.And(state.side == "SELL", state.held_qty > 0, state.quantity <= state.held_qty)
    is_covering_short = z3.And(state.side == "BUY", state.held_qty < 0, state.quantity <= -state.held_qty)
    reduces_exposure = z3.Or(is_reducing_long, is_covering_short)
    is_flipping = z3.Or(
        z3.And(state.side == "SELL", state.held_qty > 0, state.quantity > state.held_qty),
        z3.And(state.side == "BUY", state.held_qty < 0, state.quantity > -state.held_qty),
    )

    # 1. Fail-closed Kill Switch check (corrupt always blocks; explicit trip blocks unless
    #    reduces_exposure and allow_reducing_exits_when_kill_switch_tripped=True)
    if policy.allow_reducing_exits_when_kill_switch_tripped:
        conjuncts.append(z3.Not(state.kill_switch_corrupt))
        conjuncts.append(z3.Implies(state.kill_switch_tripped, reduces_exposure))
    else:
        conjuncts.append(z3.Not(state.kill_switch_corrupt))
        conjuncts.append(z3.Not(state.kill_switch_tripped))

    # 3b. Order-type enforcement (LIMIT-only unless allow_market_orders=True or opt-in reducing exit)
    if policy.allow_market_orders_for_reducing_exits:
        conjuncts.append(z3.Implies(z3.And(z3.Not(eff_allow_market), z3.Not(reduces_exposure)), state.order_type == "LIMIT"))
    else:
        conjuncts.append(z3.Implies(z3.Not(eff_allow_market), state.order_type == "LIMIT"))

    conjuncts.append(z3.Implies(z3.And(state.side == "SELL", z3.Not(eff_allow_shorting)), state.held_qty >= state.quantity))

    # 5. Daily loss circuit breaker (exits allowed)
    daily_loss_usd = z3.If(state.daily_pnl_usd >= 0, z3.RealVal(0), -state.daily_pnl_usd)
    max_dl_pct = _real(z3, policy.max_daily_loss_pct)
    conjuncts.append(z3.Implies(z3.Not(reduces_exposure), daily_loss_usd * 100 < max_dl_pct * state.nav_usd))
    day_start_loss_usd = z3.If(
        state.nav_usd >= state.day_start_equity_usd,
        z3.RealVal(0),
        state.day_start_equity_usd - state.nav_usd,
    )
    conjuncts.append(
        z3.Implies(
            z3.And(z3.Not(reduces_exposure), state.has_day_start_equity),
            day_start_loss_usd * 100 < max_dl_pct * state.day_start_equity_usd,
        )
    )

    # 5a. Day-start equity requirement
    if policy.require_day_start_equity:
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(state.has_day_start_equity, state.day_start_session_valid),
            )
        )

    # 5b. Real-time broker-synced intraday drawdown circuit breaker (pct & USD)
    if policy.max_daily_drawdown_pct is not None or policy.max_daily_drawdown_usd is not None:
        eff_eq_max_age = (
            min(policy.max_snapshot_age_seconds, policy.max_quote_age_seconds)
            if policy.max_quote_age_seconds is not None
            else policy.max_snapshot_age_seconds
        )
        eq_fresh = z3.And(
            state.has_equity_snapshot,
            state.equity_snapshot_age_seconds >= _real(z3, -5.0),
            state.equity_snapshot_age_seconds <= _real(z3, eff_eq_max_age),
        )
        if policy.allow_reducing_exits_when_kill_switch_tripped:
            conjuncts.append(z3.Implies(z3.Not(reduces_exposure), eq_fresh))
        else:
            conjuncts.append(eq_fresh)

        hwm_base = z3.If(
            z3.And(state.has_day_start_equity, state.day_start_equity_usd > state.day_hwm_equity_usd),
            state.day_start_equity_usd,
            state.day_hwm_equity_usd,
        )
        hwm_eff = z3.If(state.synced_equity_usd > hwm_base, state.synced_equity_usd, hwm_base)
        if policy.max_daily_drawdown_pct is not None:
            conjuncts.append(
                z3.Implies(
                    z3.And(z3.Not(reduces_exposure), eq_fresh),
                    (hwm_eff - state.synced_equity_usd) * 100 <= _real(z3, policy.max_daily_drawdown_pct) * hwm_eff,
                )
            )
        if policy.max_daily_drawdown_usd is not None:
            conjuncts.append(
                z3.Implies(
                    z3.And(z3.Not(reduces_exposure), eq_fresh),
                    (hwm_eff - state.synced_equity_usd) <= _real(z3, policy.max_daily_drawdown_usd),
                )
            )

    # 5c. Stale quote / market data circuit breaker
    if policy.max_quote_age_seconds is not None:
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(
                    state.has_quote_timestamp,
                    state.quote_age_seconds >= _real(z3, -5.0),
                    state.quote_age_seconds <= _real(z3, policy.max_quote_age_seconds),
                ),
            )
        )

    # 6. Max open positions
    conjuncts.append(z3.Implies(state.held_qty == 0, state.open_position_count < policy.max_open_positions))

    # 6b. Session caps & cutoffs (non-reducing only)
    if policy.max_entries_per_session is not None:
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(reduces_exposure), z3.Not(exempt_entry_cap)),
                state.session_entries < policy.max_entries_per_session,
            )
        )
    if policy.block_last_session_of_week:
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(reduces_exposure), z3.Not(exempt_last_session)),
                z3.Not(state.is_last_session_of_week),
            )
        )
    if policy.early_close_entry_cutoff_minutes is not None:
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(reduces_exposure), z3.Not(exempt_cutoff), state.is_early_close),
                state.mins_before_early_close > policy.early_close_entry_cutoff_minutes,
            )
        )
    cutoff_mins = _parse_hhmm_minutes(policy.no_entries_after_et)
    if cutoff_mins is not None:
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(reduces_exposure), z3.Not(exempt_cutoff)),
                state.eval_et_minutes < cutoff_mins,
            )
        )

    # 6c. Monitor heartbeat
    if policy.require_monitor_heartbeat:
        conjuncts.append(z3.Implies(z3.Not(reduces_exposure), state.heartbeat_ok))

    # 6d. Opt-in desk entry rules (new exposure only)
    if policy.min_signal_score is not None:
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(state.has_signal_score, state.signal_score >= _real(z3, policy.min_signal_score)),
            )
        )
    if policy.allowed_asset_classes is not None:
        allowed_ac = [a.strip().upper() for a in policy.allowed_asset_classes if isinstance(a, str) and a.strip()]
        ac_ok = z3.And(state.has_asset_class, z3.Or(*[state.asset_class == z3.StringVal(a) for a in allowed_ac])) if allowed_ac else z3.BoolVal(False)
        conjuncts.append(z3.Implies(z3.Not(reduces_exposure), ac_ok))
    if policy.allowed_listing_countries is not None:
        allowed_lc = [c.strip().upper() for c in policy.allowed_listing_countries if isinstance(c, str) and c.strip()]
        lc_ok = z3.And(state.has_listing_country, z3.Or(*[state.listing_country == z3.StringVal(c) for c in allowed_lc])) if allowed_lc else z3.BoolVal(False)
        conjuncts.append(z3.Implies(z3.Not(reduces_exposure), lc_ok))
    if policy.require_day_time_in_force:
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(state.has_time_in_force, state.time_in_force == z3.StringVal("DAY")),
            )
        )
    if policy.require_regular_hours_entries:
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(state.has_outside_rth, z3.Not(state.outside_rth)),
            )
        )
    if policy.max_drawdown_from_peak_pct is not None:
        peak = z3.If(state.equity_peak_usd > state.nav_usd, state.equity_peak_usd, state.nav_usd)
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(
                    state.has_equity_peak,
                    (peak - state.nav_usd) * 100 < _real(z3, policy.max_drawdown_from_peak_pct) * peak,
                ),
            )
        )
    if policy.max_consecutive_losses is not None:
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(state.has_recent_trade_wins, state.consecutive_losses < policy.max_consecutive_losses),
            )
        )
    if policy.max_stale_bars is not None:
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(state.has_data_as_of, state.stale_bars_age < policy.max_stale_bars),
            )
        )
    if policy.max_sector_positions is not None:
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                z3.And(state.has_sector, state.sector_positions < policy.max_sector_positions),
            )
        )

    # 7. Reference / entry / sizing price & marketable limit deviation
    is_mkt = state.order_type == "MARKET"
    has_entry_price = z3.If(is_mkt, z3.Or(state.has_limit_price, state.has_ref_price), state.has_limit_price)
    conjuncts.append(has_entry_price)
    entry_price = z3.If(
        is_mkt,
        z3.If(state.has_limit_price, state.limit_price, state.ref_price),
        state.limit_price,
    )
    sizing_price = state.sizing_price
    conjuncts.append(
        z3.Implies(
            z3.And(z3.Not(is_mkt), state.has_limit_price, state.has_ref_price),
            z3.If(
                state.side == "SELL",
                state.limit_price * 10_000 >= state.ref_price * _real(z3, 10_000.0 - policy.max_marketable_deviation_bps),
                state.limit_price * 10_000 <= state.ref_price * _real(z3, 10_000.0 + policy.max_marketable_deviation_bps),
            ),
        )
    )

    order_notional = state.quantity * sizing_price * state.mult
    abs_held_qty = z3.If(state.held_qty >= 0, state.held_qty, -state.held_qty)
    post_flip_notional = (state.quantity - abs_held_qty) * sizing_price * state.mult
    post_symbol_notional = z3.If(is_flipping, post_flip_notional, state.held_notional_usd + order_notional)
    proj_gross_no_pending = z3.If(
        is_flipping,
        state.other_gross_exposure_usd + post_flip_notional,
        state.gross_exposure_usd + order_notional,
    )
    proj_gross_usd = proj_gross_no_pending + state.pending_gross_usd

    # 8. Max order notional cap (optional exemption for strictly reducing closes)
    if policy.exempt_reducing_exits_from_notional_cap:
        conjuncts.append(z3.Implies(z3.Not(reduces_exposure), order_notional <= eff_max_notional))
    else:
        conjuncts.append(order_notional <= eff_max_notional)

    # 8a. Cash check
    eff_cash = z3.If(state.cash_usd >= state.pending_buy_usd, state.cash_usd - state.pending_buy_usd, z3.RealVal(0))
    conjuncts.append(
        z3.Implies(
            z3.And(state.side == "BUY", z3.Not(reduces_exposure), z3.Not(eff_allow_margin)),
            order_notional <= eff_cash,
        )
    )

    # 8b. Max gross exposure cap
    conjuncts.append(
        z3.Implies(
            z3.And(eff_has_max_gross, z3.Not(reduces_exposure)),
            proj_gross_usd * 100 <= eff_max_gross_pct * state.nav_usd,
        )
    )

    # 8b'. Max net exposure cap
    if policy.max_net_exposure_pct is not None:
        after_signed = state.signed_mv_usd + z3.If(state.side == "BUY", order_notional, -order_notional)
        abs_after = z3.If(after_signed >= 0, after_signed, -after_signed)
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                abs_after * 100 <= _real(z3, policy.max_net_exposure_pct) * state.nav_usd,
            )
        )

    # 8b''. Max absolute USD net exposure cap
    if policy.max_net_exposure_usd is not None:
        base_net = z3.If(state.has_synced_net_exposure, state.synced_net_exposure_usd, state.signed_mv_usd)
        abs_base_net = z3.If(base_net >= 0, base_net, -base_net)
        conjuncts.append(
            z3.Implies(
                z3.Not(reduces_exposure),
                abs_base_net + order_notional <= _real(z3, policy.max_net_exposure_usd),
            )
        )

    # 8c. Position concentration cap (with flip deduplication + pending symbol notional)
    conjuncts.append(
        z3.Implies(
            z3.Not(reduces_exposure),
            (post_symbol_notional + state.pending_sym_notional) * 100 <= eff_max_conc_pct * state.nav_usd,
        )
    )

    # 8d. Daily cumulative notional cap
    conjuncts.append(
        z3.Implies(
            z3.Not(reduces_exposure),
            state.daily_cum_notional_usd + order_notional <= eff_max_daily_cum,
        )
    )

    # 8e. Sliding 60-second rate limit
    conjuncts.append(
        z3.Implies(
            z3.Not(reduces_exposure),
            state.recent_orders_1m < policy.max_orders_per_minute,
        )
    )

    # 9. Stop-loss validation & risk computation
    is_pm = z3.Or(
        state.venue_type == "PREDICTION_MARKET",
        state.venue == "kalshi",
        state.venue == "polymarket",
    )
    is_payment = state.venue == z3.StringVal("x402")
    risk_anchor_price = z3.If(z3.And(is_mkt, state.side == "BUY"), sizing_price, entry_price)
    valid_stop_dir = z3.If(
        state.side == "BUY",
        state.stop_price < entry_price,
        state.stop_price > entry_price,
    )
    conjuncts.append(z3.Implies(state.has_stop_price, valid_stop_dir))
    conjuncts.append(
        z3.Implies(
            z3.And(eff_require_stop, z3.Not(is_pm), z3.Not(is_payment), z3.Not(reduces_exposure)),
            state.has_stop_price,
        )
    )

    pm_stop_dist = z3.If(
        state.side == "BUY",
        sizing_price,
        z3.If(1.0 - entry_price > 0, 1.0 - entry_price, z3.RealVal(0)),
    )
    stop_distance = z3.If(
        state.has_stop_price,
        z3.If(state.side == "BUY", risk_anchor_price - state.stop_price, state.stop_price - risk_anchor_price),
        z3.If(is_pm, pm_stop_dist, z3.RealVal(0)),
    )
    has_stop_distance = z3.Or(
        z3.And(state.has_stop_price, valid_stop_dir),
        z3.And(z3.Not(state.has_stop_price), is_pm, pm_stop_dist > 0),
    )

    trade_risk_usd = stop_distance * state.quantity * state.mult
    eff_heat_usd = state.stopped_or_pm_heat_usd + state.unstopped_equity_mv_usd * _real(
        z3, policy.unstopped_position_heat_pct / 100.0
    )

    # 10 & 11. Per-trade risk cap & total portfolio heat cap
    conjuncts.append(
        z3.Implies(
            has_stop_distance,
            z3.And(
                trade_risk_usd * 100 <= eff_max_risk_pct * state.nav_usd,
                eff_heat_usd * 100 + trade_risk_usd * 100 <= eff_max_heat_pct * state.nav_usd,
            ),
        )
    )

    # 11b & 11c. Correlation merge
    if policy.correlation_merge_threshold is not None:
        th = float(policy.correlation_merge_threshold)
        cluster_terms = [b for b_th, b in state.corr_buckets.items() if b_th >= th]
        cluster_risk_usd = z3.Sum(*cluster_terms) if cluster_terms else z3.RealVal(0)
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(reduces_exposure), z3.Not(has_stop_distance), state.open_position_count > 0),
                z3.BoolVal(False),
            )
        )
        conjuncts.append(
            z3.Implies(
                z3.And(has_stop_distance, z3.Not(reduces_exposure), state.open_position_count > 0),
                (cluster_risk_usd + trade_risk_usd) * 100 <= eff_max_risk_pct * state.nav_usd,
            )
        )

    # 12. Target direction & Fractional-Kelly sizing
    valid_target_dir = z3.If(
        state.side == "BUY",
        state.target_price > entry_price,
        state.target_price < entry_price,
    )
    conjuncts.append(z3.Implies(z3.And(has_stop_distance, state.has_target_price), valid_target_dir))

    if policy.enforce_kelly_sizing:
        frac_mult = _real(z3, policy.fractional_kelly_multiplier)
        max_conf = _real(z3, policy.max_kelly_confidence)
        if policy.kelly_win_rate_source == "proposal_confidence":
            p_prop = z3.If(state.confidence <= max_conf, state.confidence, max_conf)
            target_dist = z3.If(
                state.side == "BUY",
                state.target_price - entry_price,
                entry_price - state.target_price,
            )
            # Section 10 already enforces trade_risk_pct <= eff_max_risk_pct, so when
            # enforce_trusted_kelly=True, <= min(raw_kelly, eff_max) holds iff <= raw_kelly.
            kelly_ok = z3.And(
                p_prop * target_dist > (1.0 - p_prop) * stop_distance,
                trade_risk_usd * target_dist <= state.nav_usd * frac_mult * (p_prop * target_dist - (1.0 - p_prop) * stop_distance),
            )
            conjuncts.append(z3.Implies(z3.And(has_stop_distance, state.has_target_price, valid_target_dir), kelly_ok))
        else:
            p_meas = z3.If(state.measured_win_rate <= max_conf, state.measured_win_rate, max_conf)
            b_meas = state.measured_payoff_ratio
            kelly_meas_ok = z3.And(
                p_meas * b_meas > (1.0 - p_meas),
                trade_risk_usd * b_meas <= state.nav_usd * frac_mult * (p_meas * b_meas - (1.0 - p_meas)),
            )
            conjuncts.append(
                z3.Implies(
                    z3.And(has_stop_distance, z3.Not(reduces_exposure), state.has_measured_kelly),
                    kelly_meas_ok,
                )
            )

    # 13. Prediction market exposure cap
    proj_pm_usd = z3.If(
        is_flipping,
        z3.If(
            state.existing_pm_exposure_usd >= state.held_notional_usd,
            state.existing_pm_exposure_usd - state.held_notional_usd,
            z3.RealVal(0),
        )
        + post_symbol_notional
        + state.pending_sym_notional,
        state.existing_pm_exposure_usd + order_notional + state.pending_sym_notional,
    )
    conjuncts.append(
        z3.Implies(
            z3.And(is_pm, z3.Not(reduces_exposure)),
            proj_pm_usd * 100 <= _real(z3, policy.max_prediction_market_exposure_pct) * state.nav_usd,
        )
    )

    core_ok = z3.And(*conjuncts)

    # 14. Composable AST rules separated into 3-valued verdict actions
    veto_hits: list[Any] = []
    hold_hits: list[Any] = []
    if include_composable_rules and policy.composable_rules:
        for rule in policy.composable_rules:
            cond = _translate_rule_node(z3, rule.when, state)
            if rule.action == "HOLD_FOR_APPROVAL":
                hold_hits.append(cond)
            else:
                veto_hits.append(cond)

    veto_rules_hit = z3.Or(*veto_hits) if veto_hits else z3.BoolVal(False)
    hold_rules_hit = z3.Or(*hold_hits) if hold_hits else z3.BoolVal(False)

    not_vetoed = z3.And(core_ok, z3.Not(veto_rules_hit))
    allows = z3.And(not_vetoed, z3.Not(hold_rules_hit))
    held = z3.And(not_vetoed, hold_rules_hit)

    meta = {
        "eff_max_notional": eff_max_notional,
        "eff_max_risk_pct": eff_max_risk_pct,
        "eff_require_stop": eff_require_stop,
        "in_stop_exempt_sleeve": in_stop_exempt_sleeve,
        "is_pm": is_pm,
        "reduces_exposure": reduces_exposure,
        "mult": state.mult,
        "order_notional": order_notional,
        "sizing_price": sizing_price,
        "entry_price": entry_price,
        "stop_distance": stop_distance,
        "has_stop_distance": has_stop_distance,
    }
    return PolicyVerdictFormulas(
        allows=allows,
        not_vetoed=not_vetoed,
        held=held,
        core_ok=core_ok,
        veto_rules_hit=veto_rules_hit,
        hold_rules_hit=hold_rules_hit,
        meta=meta,
    )


def encode_policy_approved(
    z3: Any,
    state: _SymbolicState,
    policy: RiskPolicy,
    *,
    include_composable_rules: bool = True,
) -> tuple[Any, dict[str, Any]]:
    """Backward-compatible wrapper returning (allows_formula, metadata)."""
    verdict = encode_policy_verdict(
        z3,
        state,
        policy,
        include_composable_rules=include_composable_rules,
    )
    return verdict.allows, verdict.meta


def _z3_model_value(z3: Any, model: Any, expr: Any) -> Any:
    val = model.eval(expr, model_completion=True)
    if z3.is_bool(expr):
        return bool(z3.is_true(val))
    if z3.is_int(expr):
        return int(val.as_long())
    if z3.is_string(expr):
        return val.as_string()
    if z3.is_real(expr):
        if isinstance(val, z3.AlgebraicNumRef):
            val = val.approx(15)
        frac = val.as_fraction()
        return float(frac)
    return str(val)


def _extract_witness(z3: Any, model: Any, state: _SymbolicState) -> dict[str, Any]:
    """Extract a human-readable concrete (proposal, portfolio, context) witness from a Z3 model."""
    has_limit = _z3_model_value(z3, model, state.has_limit_price)
    has_ref = _z3_model_value(z3, model, state.has_ref_price)
    has_stop = _z3_model_value(z3, model, state.has_stop_price)
    has_target = _z3_model_value(z3, model, state.has_target_price)
    lmt = _z3_model_value(z3, model, state.limit_price) if has_limit else None
    ref_px = _z3_model_value(z3, model, state.ref_price) if has_ref else None
    stp = _z3_model_value(z3, model, state.stop_price) if has_stop else None
    tgt = _z3_model_value(z3, model, state.target_price) if has_target else None
    qty = _z3_model_value(z3, model, state.quantity)
    sym = _z3_model_value(z3, model, state.symbol)
    vtype = _z3_model_value(z3, model, state.venue_type)
    mult = contract_multiplier_for(sym, VenueType(vtype))
    otype = _z3_model_value(z3, model, state.order_type)
    if otype == "MARKET":
        eff_s_px = max(lmt or 0.0, (ref_px * 1.01) if ref_px is not None else 0.0)
        notional = (qty * eff_s_px * mult) if eff_s_px > 0 else None
    elif lmt is not None:
        eff_s_px = max(lmt, ref_px) if ref_px is not None else lmt
        notional = qty * eff_s_px * mult
    else:
        notional = (
            _z3_model_value(z3, model, state.ctx_notional)
            if _z3_model_value(z3, model, state.has_ctx_notional)
            else None
        )

    out: dict[str, Any] = {
        "order": {
            "symbol": sym,
            "side": _z3_model_value(z3, model, state.side),
            "venue": _z3_model_value(z3, model, state.venue),
            "venue_type": vtype,
            "order_type": otype,
            "quantity": qty,
            "limit_price": lmt,
            "reference_price_usd": ref_px,
            "stop_price": stp,
            "target_price": tgt,
            "notional_usd": notional,
            "confidence": _z3_model_value(z3, model, state.confidence),
            "asset_class": (
                _z3_model_value(z3, model, state.eff_asset_class)
                if _z3_model_value(z3, model, state.eff_has_asset_class)
                else None
            ),
            "listing_country": (
                _z3_model_value(z3, model, state.listing_country)
                if _z3_model_value(z3, model, state.has_listing_country)
                else None
            ),
            "time_in_force": (
                _z3_model_value(z3, model, state.time_in_force)
                if _z3_model_value(z3, model, state.has_time_in_force)
                else None
            ),
            "outside_rth": (
                _z3_model_value(z3, model, state.outside_rth)
                if _z3_model_value(z3, model, state.has_outside_rth)
                else None
            ),
        },
        "portfolio": {
            "nav_usd": _z3_model_value(z3, model, state.nav_usd),
            "cash_usd": _z3_model_value(z3, model, state.cash_usd),
            "held_quantity": _z3_model_value(z3, model, state.held_qty),
            "held_notional_usd": _z3_model_value(z3, model, state.held_notional_usd),
            "daily_pnl_usd": _z3_model_value(z3, model, state.daily_pnl_usd),
            "open_position_count": _z3_model_value(z3, model, state.open_position_count),
            "gross_exposure_pct": _z3_model_value(z3, model, state.gross_exposure_pct),
            "day_pnl_pct": _z3_model_value(z3, model, state.day_pnl_pct),
        },
        "context": {
            "instrument.domicile": (
                _z3_model_value(z3, model, state.eff_domicile)
                if _z3_model_value(z3, model, state.eff_has_domicile)
                else None
            ),
            "instrument.currency": (
                _z3_model_value(z3, model, state.eff_currency)
                if _z3_model_value(z3, model, state.eff_has_currency)
                else None
            ),
            "instrument.yield_pct": (
                _z3_model_value(z3, model, state.yield_pct)
                if _z3_model_value(z3, model, state.has_yield_pct)
                else None
            ),
            "tax.superficial_loss_risk": _z3_model_value(z3, model, state.tax_superficial_loss_risk),
            "kill_switch_tripped": _z3_model_value(z3, model, state.kill_switch_tripped),
            "eval_date_yyyymmdd": _z3_model_value(z3, model, state.eval_date_yyyymmdd),
            "eval_et_minutes": _z3_model_value(z3, model, state.eval_et_minutes),
        },
    }
    return out


def _run_solver_check(
    z3: Any,
    state: _SymbolicState,
    formula: Any,
    *,
    timeout_ms: int,
    prefer_witness_hint: bool = False,
    witness_symbols: Optional[list[str]] = None,
    pin_default_nav: bool = True,
) -> tuple[str, Optional[dict[str, Any]], float]:
    t0 = time.perf_counter()
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(state.domain)
    solver.add(formula)

    if prefer_witness_hint:
        base_hints = [
            state.held_qty == 0,
            state.open_position_count == 0,
            z3.Not(state.has_ref_price),
            z3.Not(state.has_target_price),
            state.pending_buy_usd == 0,
            state.pending_sym_notional == 0,
            state.pending_gross_usd == 0,
            state.daily_pnl_usd == 0,
            z3.Not(state.kill_switch_tripped),
        ]
        # Phase 1: try candidate symbols + EQUITY first (still formally checked by Z3 against full policy & AST!)
        for cand_sym in (witness_symbols or ["AAPL"]):
            if pin_default_nav:
                solver.push()
                solver.set("timeout", min(timeout_ms, 200))
                solver.add(
                    *base_hints,
                    state.nav_usd == _real(z3, 100_000.0),
                    state.venue_type == z3.StringVal("EQUITY"),
                    state.symbol == z3.StringVal(cand_sym),
                )
                if solver.check() == z3.sat:
                    elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                    return "sat", _extract_witness(z3, solver.model(), state), elapsed
                solver.pop()

            solver.push()
            solver.set("timeout", min(timeout_ms, 250))
            solver.add(
                *base_hints,
                state.venue_type == z3.StringVal("EQUITY"),
                state.symbol == z3.StringVal(cand_sym),
            )
            if solver.check() == z3.sat:
                elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
                return "sat", _extract_witness(z3, solver.model(), state), elapsed
            solver.pop()

        # Phase 2: unpinned symbol with clean baseline scalars
        solver.push()
        solver.set("timeout", min(timeout_ms, 500))
        solver.add(*base_hints)
        if solver.check() == z3.sat:
            elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
            return "sat", _extract_witness(z3, solver.model(), state), elapsed
        solver.pop()
        solver.set("timeout", timeout_ms)

    res = solver.check()
    elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
    if res == z3.unsat:
        return "unsat", None, elapsed
    if res == z3.sat:
        return "sat", _extract_witness(z3, solver.model(), state), elapsed
    return "unknown", None, elapsed


def evaluate_policy_z3_ground(
    proposal: TradeProposal,
    portfolio: PortfolioSnapshot,
    policy: RiskPolicy,
    *,
    rule_context: Optional[Mapping[str, Any]] = None,
    now: Optional[datetime] = None,
    daily_cumulative_notional_usd: float = 0.0,
    recent_order_count_1m: int = 0,
    heartbeat_ok: bool = True,
    kill_switch_tripped: bool = False,
    kill_switch_corrupt: bool = False,
    timeout_ms: int = 2000,
) -> Literal["ALLOW", "HOLD_FOR_APPROVAL", "VETO"]:
    """Evaluate a concrete (TradeProposal, PortfolioSnapshot, RiskPolicy) in Z3 for differential testing."""
    z3 = _require_z3()
    state = _build_symbolic_state(
        z3,
        [policy],
        concrete_mult=proposal.contract_multiplier,
        allow_symbolic_kill_switch=True,
    )
    verdict = encode_policy_verdict(z3, state, policy)

    eval_dt = (now or proposal.created_at).astimezone(timezone.utc)
    eval_et = eval_dt.astimezone(_ET)
    sym = proposal.symbol.strip().upper()
    venue = proposal.venue.strip().lower()
    held_qty = portfolio.held_quantity(sym)
    held_notional = portfolio.held_notional_usd(sym)
    other_gross = max(0.0, portfolio.gross_exposure_usd - held_notional)

    this_signed_mv = sum(
        pos.quantity * pos.current_price * pos.contract_multiplier
        for pos in portfolio.open_positions
        if pos.symbol == sym and pos.quantity != 0
    )
    other_signed_mv = (
        sum(
            pos.quantity * pos.current_price * pos.contract_multiplier
            for pos in portfolio.open_positions
            if pos.quantity != 0
        )
        - this_signed_mv
    )
    other_pm = sum(
        pos.market_value_usd
        for pos in portfolio.open_positions
        if pos.symbol != sym
        and pos.quantity != 0
        and (pos.venue_type == VenueType.PREDICTION_MARKET or pos.venue in {"polymarket", "kalshi"})
    )

    ref_px = resolve_reference_price(proposal, portfolio)
    ctx_notional = _lookup_context(rule_context, "order.notional_usd")
    has_ctx_notional = isinstance(ctx_notional, (int, float)) and not isinstance(ctx_notional, bool) and math.isfinite(float(ctx_notional)) and float(ctx_notional) > 0

    ctx_ac = _lookup_context(rule_context, "order.asset_class")
    ctx_dom = _lookup_context(rule_context, "instrument.domicile")
    ctx_ccy = _lookup_context(rule_context, "instrument.currency")
    ctx_yield = _lookup_context(rule_context, "instrument.yield_pct")
    has_yield = isinstance(ctx_yield, (int, float)) and not isinstance(ctx_yield, bool) and math.isfinite(float(ctx_yield))
    ctx_sup = _lookup_context(rule_context, "tax.superficial_loss_risk")

    if isinstance(ctx_sup, bool):
        sup_risk = ctx_sup
    else:
        sup_risk = False
        if proposal.side == Side.BUY and portfolio.recent_loss_sales:
            prop_utc = eval_dt.date()
            for sale in portfolio.recent_loss_sales:
                if sale.symbol.strip().upper() != sym:
                    continue
                sold_dt = sale.sold_at if sale.sold_at.tzinfo else sale.sold_at.replace(tzinfo=timezone.utc)
                if abs((prop_utc - sold_dt.astimezone(timezone.utc).date()).days) <= 30:
                    sup_risk = True
                    break

    pf_recent_sale = False
    if proposal.side == Side.BUY and portfolio.recent_loss_sales:
        prop_utc = eval_dt.date()
        for sale in portfolio.recent_loss_sales:
            if sale.symbol.strip().upper() != sym:
                continue
            sold_dt = sale.sold_at if sale.sold_at.tzinfo else sale.sold_at.replace(tzinfo=timezone.utc)
            if abs((prop_utc - sold_dt.astimezone(timezone.utc).date()).days) <= 30:
                pf_recent_sale = True
                break

    stopped_or_pm_heat = 0.0
    unstopped_eq_mv = 0.0
    for pos in portfolio.open_positions:
        if pos.quantity == 0:
            continue
        if pos.stop_price is not None:
            stopped_or_pm_heat += abs(pos.current_price - pos.stop_price) * abs(pos.quantity) * pos.contract_multiplier
        elif pos.venue_type == VenueType.PREDICTION_MARKET or pos.venue in {"polymarket", "kalshi"}:
            stopped_or_pm_heat += abs(pos.quantity) * pos.current_price
        else:
            _, pos_sl = policy.resolve_sleeve(pos.symbol)
            if pos_sl is None or pos_sl.require_stop_loss is not False:
                unstopped_eq_mv += pos.market_value_usd

    cal = policy.exchange_calendar()
    try:
        is_last_week = cal.is_last_session_of_week(eval_et.date()) if policy.block_last_session_of_week else False
    except Exception:
        is_last_week = True
    try:
        early = cal.is_early_close(eval_et.date()) if policy.early_close_entry_cutoff_minutes is not None else False
        close_t = cal.close_time(eval_et.date()) if early else None
        mins_before = (
            int((close_t.hour * 60 + close_t.minute) - (eval_et.hour * 60 + eval_et.minute))
            if (early and close_t is not None)
            else 720
        )
    except Exception:
        early = True
        mins_before = -1

    dse_valid = False
    if portfolio.day_start_equity_usd is not None and portfolio.day_start_session is not None:
        try:
            dse_valid = portfolio.day_start_session == cal.previous_session(eval_et.date())
        except Exception:
            dse_valid = False

    consec_losses = 0
    if portfolio.recent_trade_wins is not None and policy.max_consecutive_losses is not None:
        n = policy.max_consecutive_losses
        rec = list(portfolio.recent_trade_wins)
        consec_losses = n if (len(rec) >= n and not any(rec[-n:])) else 0

    sec_positions = 0
    if proposal.sector:
        sec_cf = proposal.sector.strip().casefold()
        for pos in portfolio.open_positions:
            if pos.quantity != 0 and (not pos.sector or pos.sector.strip().casefold() == sec_cf):
                sec_positions += 1

    corr_vals: dict[float, float] = {}
    if policy.correlation_merge_threshold is not None:
        for th in state.corr_buckets:
            bucket = 0.0
            for pos in portfolio.open_positions:
                if pos.quantity == 0:
                    continue
                rho = 1.0 if pos.symbol == sym else portfolio.correlation(sym, pos.symbol)
                if rho is None or rho > th:
                    bucket += _position_risk_usd(pos, policy)
            corr_vals[th] = bucket

    def _norm_upper(val: Any) -> Optional[str]:
        if isinstance(val, str) and val.strip():
            return val.strip().upper()
        return None

    ac_str = _norm_upper(proposal.asset_class)
    ctx_ac_str = _norm_upper(ctx_ac)
    lc_str = _norm_upper(proposal.listing_country)
    ctx_dom_str = _norm_upper(ctx_dom)
    ctx_ccy_str = _norm_upper(ctx_ccy)
    tif_str = _norm_upper(proposal.time_in_force)

    has_eq_snap = portfolio.synced_equity_usd is not None and portfolio.equity_snapshot_updated_at is not None
    eq_snap_age = 0.0
    if has_eq_snap and portfolio.equity_snapshot_updated_at is not None:
        eq_u = portfolio.equity_snapshot_updated_at
        eq_u_utc = eq_u.replace(tzinfo=timezone.utc) if eq_u.tzinfo is None else eq_u.astimezone(timezone.utc)
        eq_snap_age = (eval_dt - eq_u_utc).total_seconds()
    synced_eq_val = float(portfolio.synced_equity_usd) if portfolio.synced_equity_usd is not None else portfolio.nav_usd
    day_hwm_val = (
        float(portfolio.day_high_water_mark_usd)
        if portfolio.day_high_water_mark_usd is not None
        else synced_eq_val
    )
    resolved_qts = _resolve_quote_timestamp(proposal, portfolio, rule_context)
    has_qts = resolved_qts is not None
    q_age_val = (eval_dt - resolved_qts.astimezone(timezone.utc)).total_seconds() if resolved_qts is not None else 0.0
    has_synced_net = portfolio.synced_net_exposure_usd is not None
    synced_net_val = float(portfolio.synced_net_exposure_usd) if has_synced_net else 0.0

    base_eqs = [
        state.symbol == z3.StringVal(sym),
        state.side == z3.StringVal(proposal.side.value),
        state.venue == z3.StringVal(venue),
        state.venue_type == z3.StringVal(proposal.venue_type.value),
        state.order_type == z3.StringVal(proposal.order_type.value),
        state.quantity == _real(z3, proposal.quantity),
        state.has_limit_price == z3.BoolVal(proposal.limit_price is not None and proposal.limit_price > 0),
        state.limit_price == _real(z3, proposal.limit_price if (proposal.limit_price is not None and proposal.limit_price > 0) else 1.0),
        state.has_ref_price == z3.BoolVal(ref_px is not None and ref_px > 0),
        state.ref_price == _real(z3, ref_px if (ref_px is not None and ref_px > 0) else 1.0),
        state.has_stop_price == z3.BoolVal(proposal.stop_price is not None and proposal.stop_price > 0),
        state.stop_price == _real(z3, proposal.stop_price if (proposal.stop_price is not None and proposal.stop_price > 0) else 1.0),
        state.has_target_price == z3.BoolVal(proposal.target_price is not None and proposal.target_price > 0),
        state.target_price == _real(z3, proposal.target_price if (proposal.target_price is not None and proposal.target_price > 0) else 1.0),
        state.confidence == _real(z3, proposal.confidence),
        state.has_ctx_notional == z3.BoolVal(has_ctx_notional),
        state.ctx_notional == _real(z3, float(ctx_notional) if has_ctx_notional else 1.0),
        state.nav_usd == _real(z3, portfolio.nav_usd),
        state.cash_usd == _real(z3, portfolio.cash_usd),
        state.held_qty == _real(z3, held_qty),
        state.held_notional_usd == _real(z3, held_notional),
        state.other_gross_exposure_usd == _real(z3, other_gross),
        state.other_signed_mv_usd == _real(z3, other_signed_mv),
        state.other_pm_exposure_usd == _real(z3, other_pm),
        state.pending_buy_usd == _real(z3, portfolio.pending_buy_usd()),
        state.pending_sym_notional == _real(z3, portfolio.pending_notional_for(sym)),
        state.pending_gross_usd == _real(z3, max(portfolio.pending_gross_usd(), portfolio.pending_notional_for(sym))),
        state.open_position_count == z3.IntVal(portfolio.open_position_count),
        state.daily_pnl_usd == _real(z3, portfolio.daily_pnl_usd),
        state.has_day_start_equity == z3.BoolVal(portfolio.day_start_equity_usd is not None),
        state.day_start_equity_usd == _real(z3, portfolio.day_start_equity_usd if portfolio.day_start_equity_usd is not None else portfolio.nav_usd),
        state.day_start_session_valid == z3.BoolVal(dse_valid),
        state.session_entries == z3.IntVal(portfolio.session_entries),
        state.daily_cum_notional_usd == _real(z3, daily_cumulative_notional_usd),
        state.recent_orders_1m == z3.IntVal(recent_order_count_1m),
        state.stopped_or_pm_heat_usd == _real(z3, stopped_or_pm_heat),
        state.unstopped_equity_mv_usd == _real(z3, min(unstopped_eq_mv, portfolio.gross_exposure_usd)),
        state.is_last_session_of_week == z3.BoolVal(is_last_week),
        state.is_early_close == z3.BoolVal(early),
        state.mins_before_early_close == z3.IntVal(mins_before),
        state.eval_et_minutes == z3.IntVal(eval_et.hour * 60 + eval_et.minute),
        state.eval_year == z3.IntVal(eval_et.year),
        state.eval_month == z3.IntVal(eval_et.month),
        state.eval_day == z3.IntVal(eval_et.day),
        state.heartbeat_ok == z3.BoolVal(heartbeat_ok),
        state.kill_switch_tripped == z3.BoolVal(kill_switch_tripped or kill_switch_corrupt),
        state.kill_switch_corrupt == z3.BoolVal(kill_switch_corrupt),
        state.has_signal_score == z3.BoolVal(proposal.signal_score is not None),
        state.signal_score == _real(z3, proposal.signal_score if proposal.signal_score is not None else 0.0),
        state.has_asset_class == z3.BoolVal(ac_str is not None),
        state.asset_class == z3.StringVal(ac_str or ""),
        state.ctx_has_asset_class == z3.BoolVal(ctx_ac_str is not None),
        state.ctx_asset_class == z3.StringVal(ctx_ac_str or ""),
        state.has_listing_country == z3.BoolVal(lc_str is not None),
        state.listing_country == z3.StringVal(lc_str or ""),
        state.ctx_has_domicile == z3.BoolVal(ctx_dom_str is not None),
        state.ctx_domicile == z3.StringVal(ctx_dom_str or ""),
        state.ctx_has_currency == z3.BoolVal(ctx_ccy_str is not None),
        state.ctx_currency == z3.StringVal(ctx_ccy_str or ""),
        state.has_yield_pct == z3.BoolVal(has_yield),
        state.yield_pct == _real(z3, float(ctx_yield) if has_yield else 0.0),
        state.has_time_in_force == z3.BoolVal(tif_str is not None),
        state.time_in_force == z3.StringVal(tif_str or ""),
        state.has_outside_rth == z3.BoolVal(proposal.outside_rth is not None),
        state.outside_rth == z3.BoolVal(bool(proposal.outside_rth) if proposal.outside_rth is not None else True),
        state.has_equity_peak == z3.BoolVal(portfolio.equity_peak_usd is not None),
        state.equity_peak_usd == _real(z3, portfolio.equity_peak_usd if portfolio.equity_peak_usd is not None else portfolio.nav_usd),
        state.has_equity_snapshot == z3.BoolVal(has_eq_snap),
        state.equity_snapshot_age_seconds == _real(z3, eq_snap_age),
        state.synced_equity_usd == _real(z3, synced_eq_val),
        state.day_hwm_equity_usd == _real(z3, day_hwm_val),
        state.has_quote_timestamp == z3.BoolVal(has_qts),
        state.quote_age_seconds == _real(z3, q_age_val),
        state.has_synced_net_exposure == z3.BoolVal(has_synced_net),
        state.synced_net_exposure_usd == _real(z3, synced_net_val),
        state.has_recent_trade_wins == z3.BoolVal(portfolio.recent_trade_wins is not None),
        state.consecutive_losses == z3.IntVal(consec_losses),
        state.has_data_as_of == z3.BoolVal(proposal.data_as_of is not None),
        state.stale_bars_age == z3.IntVal(0),
        state.has_sector == z3.BoolVal(bool(proposal.sector)),
        state.sector_positions == z3.IntVal(sec_positions),
        state.has_measured_kelly == z3.BoolVal(
            portfolio.measured_win_rate is not None and portfolio.measured_payoff_ratio is not None
        ),
        state.measured_win_rate == _real(z3, portfolio.measured_win_rate if portfolio.measured_win_rate is not None else 0.5),
        state.measured_payoff_ratio == _real(z3, portfolio.measured_payoff_ratio if portfolio.measured_payoff_ratio is not None else 2.0),
        state.pf_recent_loss_sale == z3.BoolVal(pf_recent_sale),
        state.tax_superficial_loss_risk == z3.BoolVal(sup_risk),
    ]
    for th, expr in state.corr_buckets.items():
        base_eqs.append(expr == _real(z3, corr_vals.get(th, 0.0)))

    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(state.domain)
    solver.add(*base_eqs)

    solver.push()
    solver.add(verdict.not_vetoed)
    res_nv = solver.check()
    solver.pop()
    if res_nv != z3.sat:
        return "VETO"

    solver.push()
    solver.add(verdict.allows)
    res_allow = solver.check()
    solver.pop()
    return "ALLOW" if res_allow == z3.sat else "HOLD_FOR_APPROVAL"


def prove_policy_smt(
    policy: RiskPolicy,
    *,
    baseline_policy: Optional[RiskPolicy] = None,
    timeout_ms: int = 5000,
) -> SMTProofReport:
    """Formally prove 6 RiskPolicy + clearfills.rule/v1 AST theorems using the Z3 SMT solver."""
    z3 = _require_z3()
    t_start = time.perf_counter()

    policies = [policy] + ([baseline_policy] if baseline_policy is not None else [])
    state = _build_symbolic_state(z3, policies)
    v_cand = encode_policy_verdict(z3, state, policy)

    theorems: list[SMTTheoremResult] = []

    # SMT-01: NO_MARKET_ORDER_APPROVED (neither ALLOW nor HOLD_FOR_APPROVAL)
    # Distinguishes absolute ban from explicitly configured allow_market_orders_for_reducing_exits.
    smt01_query = (
        z3.And(v_cand.not_vetoed, state.order_type == z3.StringVal("MARKET"), z3.Not(v_cand.meta["reduces_exposure"]))
        if policy.allow_market_orders_for_reducing_exits
        else z3.And(v_cand.not_vetoed, state.order_type == z3.StringVal("MARKET"))
    )
    res1, model1, ms1 = _run_solver_check(
        z3,
        state,
        smt01_query,
        timeout_ms=timeout_ms,
    )
    if res1 == "unsat":
        smt01_detail = (
            "Proved unsat over all non-reducing orders/portfolios: no new/expanding/flipping MARKET order "
            "can escape veto (reducing-exit MARKET orders explicitly permitted by allow_market_orders_for_reducing_exits=True)."
            if policy.allow_market_orders_for_reducing_exits
            else "Proved unsat over all possible orders/portfolios: no order with order_type=='MARKET' can escape veto."
        )
        theorems.append(
            SMTTheoremResult(
                id="SMT-01",
                name="NO_MARKET_ORDER_APPROVED",
                goal="unsat",
                solver_result="unsat",
                passed=True,
                detail=smt01_detail,
                elapsed_ms=ms1,
            )
        )
    else:
        theorems.append(
            SMTTheoremResult(
                id="SMT-01",
                name="NO_MARKET_ORDER_APPROVED",
                goal="unsat",
                solver_result=res1,  # type: ignore[arg-type]
                passed=False,
                detail=(
                    "Falsified: policy (or a sleeve override) permits non-veto for a non-reducing MARKET order."
                    if (res1 == "sat" and policy.allow_market_orders_for_reducing_exits)
                    else (
                        "Falsified: policy (or a sleeve override) permits non-veto for a MARKET order."
                        if res1 == "sat"
                        else "Z3 solver returned unknown within timeout."
                    )
                ),
                elapsed_ms=ms1,
                counterexample=model1,
            )
        )

    # SMT-02: NOTIONAL_BOUNDED_BY_CAP
    # Distinguishes absolute cap from explicitly configured exempt_reducing_exits_from_notional_cap.
    smt02_query = (
        z3.And(
            v_cand.not_vetoed,
            v_cand.meta["order_notional"] > v_cand.meta["eff_max_notional"],
            z3.Not(v_cand.meta["reduces_exposure"]),
        )
        if policy.exempt_reducing_exits_from_notional_cap
        else z3.And(v_cand.not_vetoed, v_cand.meta["order_notional"] > v_cand.meta["eff_max_notional"])
    )
    res2, model2, ms2 = _run_solver_check(
        z3,
        state,
        smt02_query,
        timeout_ms=timeout_ms,
    )
    if res2 == "unsat":
        sleeve_note = f" (honoring {len(policy.sleeves)} sleeve override(s))" if policy.sleeves else ""
        smt02_detail = (
            f"Proved unsat over all non-reducing orders/portfolios: no non-reducing non-vetoed order exceeds "
            f"effective max_order_notional_usd (${policy.max_order_notional_usd:,.2f}{sleeve_note}; "
            f"strictly reducing exits explicitly exempt via exempt_reducing_exits_from_notional_cap=True)."
            if policy.exempt_reducing_exits_from_notional_cap
            else (
                f"Proved unsat over all possible orders/portfolios: no non-vetoed order exceeds "
                f"effective max_order_notional_usd (${policy.max_order_notional_usd:,.2f}{sleeve_note})."
            )
        )
        theorems.append(
            SMTTheoremResult(
                id="SMT-02",
                name="NOTIONAL_BOUNDED_BY_CAP",
                goal="unsat",
                solver_result="unsat",
                passed=True,
                detail=smt02_detail,
                elapsed_ms=ms2,
            )
        )
    else:
        theorems.append(
            SMTTheoremResult(
                id="SMT-02",
                name="NOTIONAL_BOUNDED_BY_CAP",
                goal="unsat",
                solver_result=res2,  # type: ignore[arg-type]
                passed=False,
                detail=(
                    "Falsified: found non-reducing non-vetoed order exceeding effective notional cap."
                    if (res2 == "sat" and policy.exempt_reducing_exits_from_notional_cap)
                    else (
                        "Falsified: found non-vetoed order exceeding effective notional cap."
                        if res2 == "sat"
                        else "Z3 solver returned unknown within timeout."
                    )
                ),
                elapsed_ms=ms2,
                counterexample=model2,
            )
        )

    # SMT-03: NO_UNSTOPPED_ACTIVE_BUY (new/expanding equity BUY without stop_price must be vetoed)
    non_exempt_equity_buy_no_stop = z3.And(
        v_cand.not_vetoed,
        state.venue_type == z3.StringVal("EQUITY"),
        z3.Not(v_cand.meta["is_pm"]),
        z3.Not(v_cand.meta["reduces_exposure"]),
        state.side == z3.StringVal("BUY"),
        z3.Not(state.has_stop_price),
        z3.Not(v_cand.meta["in_stop_exempt_sleeve"]),
    )
    res3, model3, ms3 = _run_solver_check(
        z3,
        state,
        non_exempt_equity_buy_no_stop,
        timeout_ms=timeout_ms,
    )
    if res3 == "unsat":
        theorems.append(
            SMTTheoremResult(
                id="SMT-03",
                name="NO_UNSTOPPED_ACTIVE_BUY",
                goal="unsat",
                solver_result="unsat",
                passed=True,
                detail="Proved unsat over all non-exempt active equity BUY entries: stop-loss is strictly mandatory.",
                elapsed_ms=ms3,
            )
        )
    else:
        theorems.append(
            SMTTheoremResult(
                id="SMT-03",
                name="NO_UNSTOPPED_ACTIVE_BUY",
                goal="unsat",
                solver_result=res3,  # type: ignore[arg-type]
                passed=False,
                detail=(
                    "Falsified: non-exempt equity BUY entry without stop_price can escape veto (require_stop_loss=False)."
                    if res3 == "sat"
                    else "Z3 solver returned unknown within timeout."
                ),
                elapsed_ms=ms3,
                counterexample=model3,
            )
        )

    # SMT-04: MONOTONE_TIGHTEN_ONLY on 3-valued verdict lattice (ALLOW < HOLD_FOR_APPROVAL < VETO)
    if baseline_policy is None:
        theorems.append(
            SMTTheoremResult(
                id="SMT-04",
                name="MONOTONE_TIGHTEN_ONLY",
                goal="unsat",
                solver_result="skipped",
                passed=True,
                detail="No baseline_policy supplied; monotone tighten-only inclusion check skipped.",
                elapsed_ms=0.0,
            )
        )
    else:
        v_base = encode_policy_verdict(z3, state, baseline_policy)
        loosened_lattice = z3.Or(
            z3.And(v_cand.allows, z3.Not(v_base.allows)),
            z3.And(v_cand.not_vetoed, z3.Not(v_base.not_vetoed)),
        )
        smt04_hints: list[str] = []
        for pol_src in (policy, baseline_policy):
            for s in (*pol_src.allowed_symbols, *pol_src.blocked_symbols):
                clean_s = str(s).strip().upper()
                if clean_s and clean_s not in smt04_hints:
                    smt04_hints.append(clean_s)
            for win in pol_src.insider_blackout_windows:
                if isinstance(win, Mapping) and win.get("symbol"):
                    clean_s = str(win["symbol"]).strip().upper()
                    if clean_s and clean_s not in smt04_hints:
                        smt04_hints.append(clean_s)
            for sl in pol_src.sleeves.values():
                for s in sl.symbols:
                    clean_s = str(s).strip().upper()
                    if clean_s and clean_s not in smt04_hints:
                        smt04_hints.append(clean_s)
            for rule in pol_src.composable_rules:
                for p in _iter_rule_predicates(rule.when):
                    if p.field == "order.symbol":
                        vals = p.value if isinstance(p.value, list) else [p.value]
                        for s in vals:
                            if isinstance(s, str) and s.strip():
                                clean_s = s.strip().upper()
                                if clean_s not in smt04_hints:
                                    smt04_hints.append(clean_s)
        for fallback_s in ("AAPL", "MSFT", "NVDA", "SPY"):
            if fallback_s not in smt04_hints:
                smt04_hints.append(fallback_s)
        res4, model4, ms4 = _run_solver_check(
            z3,
            state,
            loosened_lattice,
            timeout_ms=timeout_ms,
            prefer_witness_hint=True,
            witness_symbols=smt04_hints[:6],
            pin_default_nav=False,
        )
        if res4 == "unsat":
            theorems.append(
                SMTTheoremResult(
                    id="SMT-04",
                    name="MONOTONE_TIGHTEN_ONLY",
                    goal="unsat",
                    solver_result="unsat",
                    passed=True,
                    detail="Proved unsat across ALLOW < HOLD_FOR_APPROVAL < VETO: every verdict under candidate is at least as strict as baseline_policy.",
                    elapsed_ms=ms4,
                )
            )
        else:
            theorems.append(
                SMTTheoremResult(
                    id="SMT-04",
                    name="MONOTONE_TIGHTEN_ONLY",
                    goal="unsat",
                    solver_result=res4,  # type: ignore[arg-type]
                    passed=False,
                    detail=(
                        "Falsified (policy loosened): counterexample achieves a less strict verdict (ALLOW or HOLD_FOR_APPROVAL) than under baseline_policy."
                        if res4 == "sat"
                        else "Z3 solver returned unknown within timeout."
                    ),
                    elapsed_ms=ms4,
                    counterexample=model4,
                )
            )

    # SMT-05: NON_VACUOUS_POLICY (at least one order reaches ALLOW or HOLD_FOR_APPROVAL)
    blocked_or_pfic = {s.strip().upper() for s in policy.blocked_symbols}
    if policy.is_us_tax_person:
        blocked_or_pfic |= {s.strip().upper() for s in policy.pfic_symbols}
    cand_syms: list[str] = []
    for sym_candidate in (*policy.allowed_symbols, "AAPL", "MSFT", "QQQ", "ZZZCLEAN"):
        clean_s = str(sym_candidate).strip().upper()
        if clean_s and clean_s not in blocked_or_pfic and clean_s not in cand_syms:
            cand_syms.append(clean_s)
        if len(cand_syms) >= 3:
            break
    res5, model5, ms5 = _run_solver_check(
        z3,
        state,
        v_cand.not_vetoed,
        timeout_ms=timeout_ms,
        prefer_witness_hint=True,
        witness_symbols=cand_syms or ["AAPL"],
    )
    if res5 == "sat":
        sym = (model5 or {}).get("order", {}).get("symbol", "NVDA")
        notional = (model5 or {}).get("order", {}).get("notional_usd")
        n_str = f" (${notional:,.2f})" if isinstance(notional, (int, float)) else ""
        theorems.append(
            SMTTheoremResult(
                id="SMT-05",
                name="NON_VACUOUS_POLICY",
                goal="sat",
                solver_result="sat",
                passed=True,
                detail=f"Proved sat: at least one valid order satisfies policy without veto (witness: {sym}{n_str}).",
                elapsed_ms=ms5,
                witness=model5,
            )
        )
    else:
        theorems.append(
            SMTTheoremResult(
                id="SMT-05",
                name="NON_VACUOUS_POLICY",
                goal="sat",
                solver_result=res5,  # type: ignore[arg-type]
                passed=False,
                detail=(
                    "Falsified (vacuous / overblocking contradiction): every possible order is hard-VETOed by policy + composable_rules."
                    if res5 == "unsat"
                    else "Z3 solver returned unknown within timeout."
                ),
                elapsed_ms=ms5,
            )
        )

    # SMT-06: WORST_CASE_TRADE_RISK_BOUND
    # Cross-rule check verifying that no sleeve override or arithmetic path permits a stopped equity
    # entry with (limit_price, stop_price) whose risk exceeds policy.max_risk_per_trade_pct * nav / 100.
    worst_case_risk_breach = z3.And(
        v_cand.not_vetoed,
        state.venue_type == z3.StringVal("EQUITY"),
        z3.Not(v_cand.meta["is_pm"]),
        z3.Not(v_cand.meta["reduces_exposure"]),
        state.has_limit_price,
        state.has_stop_price,
        z3.If(state.side == "BUY", state.limit_price - state.stop_price, state.stop_price - state.limit_price)
        * state.quantity
        * v_cand.meta["mult"]
        * 100
        > _real(z3, policy.max_risk_per_trade_pct) * state.nav_usd,
    )
    res6, model6, ms6 = _run_solver_check(
        z3,
        state,
        worst_case_risk_breach,
        timeout_ms=timeout_ms,
    )
    if res6 == "unsat":
        theorems.append(
            SMTTheoremResult(
                id="SMT-06",
                name="WORST_CASE_TRADE_RISK_BOUND",
                goal="unsat",
                solver_result="unsat",
                passed=True,
                detail=(
                    f"Proved unsat over all stopped equity entries: per-trade stop risk never exceeds "
                    f"max_risk_per_trade_pct ({policy.max_risk_per_trade_pct:.2f}% of NAV)."
                ),
                elapsed_ms=ms6,
            )
        )
    else:
        theorems.append(
            SMTTheoremResult(
                id="SMT-06",
                name="WORST_CASE_TRADE_RISK_BOUND",
                goal="unsat",
                solver_result=res6,  # type: ignore[arg-type]
                passed=False,
                detail=(
                    "Falsified: found non-vetoed stopped equity entry exceeding global max_risk_per_trade_pct."
                    if res6 == "sat"
                    else "Z3 solver returned unknown within timeout."
                ),
                elapsed_ms=ms6,
                counterexample=model6,
            )
        )

    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    passed_count = sum(1 for t in theorems if t.passed)
    total_count = len(theorems)
    return SMTProofReport(
        z3_version=str(z3.get_version_string()),
        passed=(passed_count == total_count),
        theorems_passed=passed_count,
        theorems_total=total_count,
        elapsed_ms=total_ms,
        theorems=theorems,
    )


__all__ = [
    "PolicyVerdictFormulas",
    "SMTProofReport",
    "SMTTheoremResult",
    "SMT_PROOF_SCOPE",
    "encode_policy_approved",
    "encode_policy_verdict",
    "evaluate_policy_z3_ground",
    "is_z3_available",
    "prove_policy_smt",
]
