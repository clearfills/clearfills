"""Z3 SMT formal verifier for declarative ClearFills RiskPolicy & clearfills.rule/v1 ASTs."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import date, time as dtime
from typing import Any, Literal, Mapping, Optional

from pydantic import BaseModel, ConfigDict

from .policy import RiskPolicy, SleevePolicy
from .rule_ast import ClearFillsRule, CompositeNode, PredicateNode, RuleNode

SMT_PROOF_SCOPE = (
    "Formal Z3 SMT proof covers declarative RiskPolicy bounds and clearfills.rule/v1 AST constraints; "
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

    id: Literal["SMT-01", "SMT-02", "SMT-03", "SMT-04", "SMT-05"]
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
    has_stop_price: Any
    stop_price: Any
    has_target_price: Any
    target_price: Any
    confidence: Any
    has_ctx_notional: Any
    ctx_notional: Any
    has_notional: Any
    notional_usd: Any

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
    eval_date_yyyymmdd: Any
    heartbeat_ok: Any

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


def _collect_policy_string_chars(policies: list[RiskPolicy]) -> tuple[set[str], set[str]]:
    """Collect extra characters from uppercase/lowercase literals so symbolic Regex stays complete."""
    upper_extra: set[str] = set()
    lower_extra: set[str] = set()

    def _scan_node(node: RuleNode) -> None:
        if isinstance(node, PredicateNode):
            vals = node.value if isinstance(node.value, list) else [node.value]
            for v in vals:
                if isinstance(v, str):
                    for ch in v.strip().upper():
                        if not ("A" <= ch <= "Z" or "0" <= ch <= "9" or ch in "._-/"):
                            upper_extra.add(ch)
                    for ch in v.strip().lower():
                        if not ("a" <= ch <= "z" or "0" <= ch <= "9" or ch in "._-/"):
                            lower_extra.add(ch)
        elif isinstance(node, CompositeNode):
            if node.all:
                for c in node.all:
                    _scan_node(c)
            elif node.any:
                for c in node.any:
                    _scan_node(c)
            elif node.not_ is not None:
                _scan_node(node.not_)

    for pol in policies:
        for seq in (
            pol.allowed_symbols,
            pol.blocked_symbols,
            pol.pfic_symbols,
            pol.recent_loss_sale_symbols,
            pol.wash_sale_restricted_symbols,
            pol.allowed_asset_classes or [],
            pol.allowed_listing_countries or [],
        ):
            for item in seq:
                for ch in str(item).strip().upper():
                    if not ("A" <= ch <= "Z" or "0" <= ch <= "9" or ch in "._-/"):
                        upper_extra.add(ch)
        for sl in pol.sleeves.values():
            for item in sl.symbols:
                for ch in str(item).strip().upper():
                    if not ("A" <= ch <= "Z" or "0" <= ch <= "9" or ch in "._-/"):
                        upper_extra.add(ch)
        for v in pol.allowed_venues:
            for ch in str(v).strip().lower():
                if not ("a" <= ch <= "z" or "0" <= ch <= "9" or ch in "._-/"):
                    lower_extra.add(ch)
        for w in pol.insider_blackout_windows:
            for ch in str(w.get("symbol", "")).strip().upper():
                if not ("A" <= ch <= "Z" or "0" <= ch <= "9" or ch in "._-/"):
                    upper_extra.add(ch)
        for rule in pol.composable_rules:
            _scan_node(rule.when)

    # Forbid lowercase ASCII inside upper_extra so upper-normalized Z3 domains never admit lowercase
    upper_extra = {ch for ch in upper_extra if not ("a" <= ch <= "z")}
    lower_extra = {ch for ch in lower_extra if not ("A" <= ch <= "Z")}
    return upper_extra, lower_extra


def _build_symbolic_state(z3: Any, policies: list[RiskPolicy]) -> _SymbolicState:
    _ASCII_LOWER = "abcdefghijklmnopqrstuvwxyz"
    _ASCII_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

    symbol = z3.String("order_symbol")
    side = z3.String("order_side")
    venue = z3.String("order_venue")
    venue_type = z3.String("order_venue_type")
    order_type = z3.String("order_type")
    quantity = z3.Real("order_quantity")
    has_limit_price = z3.Bool("order_has_limit_price")
    limit_price = z3.Real("order_limit_price")
    has_stop_price = z3.Bool("order_has_stop_price")
    stop_price = z3.Real("order_stop_price")
    has_target_price = z3.Bool("order_has_target_price")
    target_price = z3.Real("order_target_price")
    confidence = z3.Real("order_confidence")
    has_ctx_notional = z3.Bool("ctx_has_notional_usd")
    ctx_notional = z3.Real("ctx_notional_usd")

    mult = z3.If(venue_type == "OPTIONS", z3.RealVal(100), z3.RealVal(1))
    has_notional = z3.Or(has_limit_price, has_ctx_notional)
    notional_usd = z3.If(
        has_limit_price,
        quantity * limit_price * mult,
        z3.If(has_ctx_notional, ctx_notional, z3.RealVal(0)),
    )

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

    is_ca_suffix = z3.Or(
        z3.SuffixOf(z3.StringVal(".TO"), symbol),
        z3.SuffixOf(z3.StringVal(".V"), symbol),
        z3.SuffixOf(z3.StringVal(".CN"), symbol),
        z3.SuffixOf(z3.StringVal(".NE"), symbol),
        z3.SuffixOf(z3.StringVal(".TSX"), symbol),
    )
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

    corr_thresholds = sorted({float(p.correlation_merge_threshold) for p in policies if p.correlation_merge_threshold is not None})
    corr_buckets: dict[float, Any] = {
        th: z3.Real(f"pf_corr_risk_bucket_{i}") for i, th in enumerate(corr_thresholds)
    }

    constraints = [
        z3.Length(symbol) >= 1,
        *[z3.Not(z3.Contains(symbol, z3.StringVal(ch))) for ch in _ASCII_LOWER],
        z3.Or(side == "BUY", side == "SELL"),
        z3.Length(venue) >= 1,
        *[z3.Not(z3.Contains(venue, z3.StringVal(ch))) for ch in _ASCII_UPPER],
        z3.Or(
            venue_type == "EQUITY",
            venue_type == "OPTIONS",
            venue_type == "CRYPTO",
            venue_type == "PREDICTION_MARKET",
            venue_type == "FUTURES",
        ),
        z3.Or(order_type == "LIMIT", order_type == "MARKET", order_type == "STOP", order_type == "STOP_LIMIT"),
        quantity > 0,
        z3.Implies(has_limit_price, limit_price > 0),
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
            eval_day <= 28,
            z3.If(
                z3.Or(eval_month == 4, eval_month == 6, eval_month == 9, eval_month == 11),
                eval_day <= 30,
                eval_day <= 31,
            ),
        ),
        mins_before_early_close >= -720,
        mins_before_early_close <= 720,
        z3.Implies(has_asset_class, z3.Length(asset_class) >= 1),
        z3.Implies(ctx_has_asset_class, z3.Length(ctx_asset_class) >= 1),
        z3.Implies(has_listing_country, z3.Length(listing_country) >= 1),
        z3.Implies(ctx_has_domicile, z3.Length(ctx_domicile) >= 1),
        z3.Implies(ctx_has_currency, z3.Length(ctx_currency) >= 1),
        z3.Implies(has_time_in_force, z3.Length(time_in_force) >= 1),
        z3.Implies(has_equity_peak, equity_peak_usd > 0),
        consecutive_losses >= 0,
        stale_bars_age >= 0,
        sector_positions >= 0,
        measured_win_rate >= 0,
        measured_win_rate <= 1,
        measured_payoff_ratio > 0,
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
        has_stop_price=has_stop_price,
        stop_price=stop_price,
        has_target_price=has_target_price,
        target_price=target_price,
        confidence=confidence,
        has_ctx_notional=has_ctx_notional,
        ctx_notional=ctx_notional,
        has_notional=has_notional,
        notional_usd=notional_usd,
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
        heartbeat_ok=heartbeat_ok,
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


def _real(z3: Any, value: float) -> Any:
    return z3.RealVal(repr(float(value)))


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
        if not isinstance(rhs, list) or not rhs:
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


def encode_policy_approved(
    z3: Any,
    state: _SymbolicState,
    policy: RiskPolicy,
    *,
    include_composable_rules: bool = True,
) -> tuple[Any, dict[str, Any]]:
    """Encode declarative RiskPolicy bounds + clearfills.rule/v1 AST into a Z3 approval formula."""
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

    # 3a. PFIC veto (BUY for US tax persons)
    if policy.is_us_tax_person:
        pfic_syms = [s.strip().upper() for s in policy.pfic_symbols if isinstance(s, str) and s.strip()]
        pfic_hit = [state.symbol == z3.StringVal(s) for s in pfic_syms]
        pfic_hit.append(z3.SuffixOf(z3.StringVal(".TO"), state.symbol))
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

    # 3b. Order-type enforcement (LIMIT-only unless allow_market_orders=True)
    conjuncts.append(z3.Implies(z3.Not(eff_allow_market), state.order_type == "LIMIT"))

    # 4. Shorting check
    is_reducing_position = z3.And(state.side == "SELL", state.held_qty >= state.quantity)
    reduces_exposure = z3.Or(
        is_reducing_position,
        z3.And(state.side == "BUY", state.held_qty < 0, state.quantity <= -state.held_qty),
    )
    conjuncts.append(z3.Implies(z3.And(state.side == "SELL", z3.Not(eff_allow_shorting)), state.held_qty >= state.quantity))

    # 5. Daily loss circuit breaker (worst of reported daily P&L and drawdown vs day_start_equity)
    daily_loss_usd = z3.If(state.daily_pnl_usd >= 0, z3.RealVal(0), -state.daily_pnl_usd)
    max_dl_pct = _real(z3, policy.max_daily_loss_pct)
    conjuncts.append(daily_loss_usd * 100 < max_dl_pct * state.nav_usd)
    day_start_loss_usd = z3.If(
        state.nav_usd >= state.day_start_equity_usd,
        z3.RealVal(0),
        state.day_start_equity_usd - state.nav_usd,
    )
    conjuncts.append(z3.Implies(state.has_day_start_equity, day_start_loss_usd * 100 < max_dl_pct * state.day_start_equity_usd))

    # 5a. Day-start equity requirement
    if policy.require_day_start_equity:
        conjuncts.append(
            z3.Implies(
                z3.Not(is_reducing_position),
                z3.And(state.has_day_start_equity, state.day_start_session_valid),
            )
        )

    # 6. Max open positions
    conjuncts.append(z3.Implies(state.held_qty == 0, state.open_position_count < policy.max_open_positions))

    # 6b. Session caps & cutoffs (non-reducing only)
    if policy.max_entries_per_session is not None:
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(is_reducing_position), z3.Not(exempt_entry_cap)),
                state.session_entries < policy.max_entries_per_session,
            )
        )
    if policy.block_last_session_of_week:
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(is_reducing_position), z3.Not(exempt_last_session)),
                z3.Not(state.is_last_session_of_week),
            )
        )
    if policy.early_close_entry_cutoff_minutes is not None:
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(is_reducing_position), z3.Not(exempt_cutoff), state.is_early_close),
                state.mins_before_early_close > policy.early_close_entry_cutoff_minutes,
            )
        )
    cutoff_mins = _parse_hhmm_minutes(policy.no_entries_after_et)
    if cutoff_mins is not None:
        conjuncts.append(
            z3.Implies(
                z3.And(z3.Not(is_reducing_position), z3.Not(exempt_cutoff)),
                state.eval_et_minutes < cutoff_mins,
            )
        )

    # 6c. Monitor heartbeat
    if policy.require_monitor_heartbeat:
        conjuncts.append(z3.Implies(z3.Not(is_reducing_position), state.heartbeat_ok))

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

    # 7. Reference / limit price required for deterministic sizing
    conjuncts.append(state.has_limit_price)
    mult = z3.If(state.venue_type == "OPTIONS", z3.RealVal(100), z3.RealVal(1))
    order_notional = state.quantity * state.limit_price * mult

    # 8. Max order notional cap
    conjuncts.append(order_notional <= eff_max_notional)

    # 8a. Cash check
    conjuncts.append(
        z3.Implies(
            z3.And(state.side == "BUY", z3.Not(is_reducing_position), z3.Not(eff_allow_margin)),
            order_notional <= state.cash_usd,
        )
    )

    # 8b. Max gross exposure cap
    conjuncts.append(
        z3.Implies(
            z3.And(eff_has_max_gross, z3.Not(is_reducing_position)),
            (state.gross_exposure_usd + order_notional) * 100 <= eff_max_gross_pct * state.nav_usd,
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

    # 8c. Position concentration cap
    conjuncts.append(
        z3.Implies(
            z3.Not(is_reducing_position),
            (state.held_notional_usd + order_notional) * 100 <= eff_max_conc_pct * state.nav_usd,
        )
    )

    # 8d. Daily cumulative notional cap
    conjuncts.append(
        z3.Implies(
            z3.Not(is_reducing_position),
            state.daily_cum_notional_usd + order_notional <= eff_max_daily_cum,
        )
    )

    # 8e. Sliding 60-second rate limit
    conjuncts.append(
        z3.Implies(
            z3.Not(is_reducing_position),
            state.recent_orders_1m < policy.max_orders_per_minute,
        )
    )

    # 9. Stop-loss validation & risk computation
    is_pm = z3.Or(
        state.venue_type == "PREDICTION_MARKET",
        state.venue == "kalshi",
        state.venue == "polymarket",
    )
    valid_stop_dir = z3.If(
        state.side == "BUY",
        state.stop_price < state.limit_price,
        state.stop_price > state.limit_price,
    )
    conjuncts.append(z3.Implies(state.has_stop_price, valid_stop_dir))
    conjuncts.append(
        z3.Implies(
            z3.And(eff_require_stop, z3.Not(is_pm), z3.Not(is_reducing_position)),
            state.has_stop_price,
        )
    )

    pm_stop_dist = z3.If(
        state.side == "BUY",
        state.limit_price,
        z3.If(1.0 - state.limit_price > 0, 1.0 - state.limit_price, z3.RealVal(0)),
    )
    stop_distance = z3.If(
        state.has_stop_price,
        z3.If(state.side == "BUY", state.limit_price - state.stop_price, state.stop_price - state.limit_price),
        z3.If(is_pm, pm_stop_dist, z3.RealVal(0)),
    )
    has_stop_distance = z3.Or(
        z3.And(state.has_stop_price, valid_stop_dir),
        z3.And(z3.Not(state.has_stop_price), is_pm, pm_stop_dist > 0),
    )

    trade_risk_usd = stop_distance * state.quantity * mult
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
                z3.And(z3.Not(is_reducing_position), z3.Not(has_stop_distance), state.open_position_count > 0),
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
        state.target_price > state.limit_price,
        state.target_price < state.limit_price,
    )
    conjuncts.append(z3.Implies(z3.And(has_stop_distance, state.has_target_price), valid_target_dir))

    if policy.enforce_kelly_sizing:
        frac_mult = _real(z3, policy.fractional_kelly_multiplier)
        max_conf = _real(z3, policy.max_kelly_confidence)
        if policy.kelly_win_rate_source == "proposal_confidence":
            p_prop = z3.If(state.confidence <= max_conf, state.confidence, max_conf)
            target_dist = z3.If(
                state.side == "BUY",
                state.target_price - state.limit_price,
                state.limit_price - state.target_price,
            )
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
    conjuncts.append(
        z3.Implies(
            is_pm,
            (state.existing_pm_exposure_usd + order_notional) * 100
            <= _real(z3, policy.max_prediction_market_exposure_pct) * state.nav_usd,
        )
    )

    # 14. Composable AST rules (clearfills.rule/v1)
    if include_composable_rules and policy.composable_rules:
        for rule in policy.composable_rules:
            conjuncts.append(z3.Not(_translate_rule_node(z3, rule.when, state)))

    meta = {
        "eff_max_notional": eff_max_notional,
        "eff_require_stop": eff_require_stop,
        "in_stop_exempt_sleeve": in_stop_exempt_sleeve,
        "is_pm": is_pm,
    }
    return z3.And(*conjuncts), meta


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
    """Extract a clean, human-readable concrete (proposal, portfolio, context) witness from a Z3 model."""
    has_limit = _z3_model_value(z3, model, state.has_limit_price)
    has_stop = _z3_model_value(z3, model, state.has_stop_price)
    has_target = _z3_model_value(z3, model, state.has_target_price)
    lmt = _z3_model_value(z3, model, state.limit_price) if has_limit else None
    stp = _z3_model_value(z3, model, state.stop_price) if has_stop else None
    tgt = _z3_model_value(z3, model, state.target_price) if has_target else None
    qty = _z3_model_value(z3, model, state.quantity)
    vtype = _z3_model_value(z3, model, state.venue_type)
    mult = 100.0 if vtype == "OPTIONS" else 1.0
    notional = (qty * lmt * mult) if (lmt is not None) else (
        _z3_model_value(z3, model, state.ctx_notional) if _z3_model_value(z3, model, state.has_ctx_notional) else None
    )

    out: dict[str, Any] = {
        "order": {
            "symbol": _z3_model_value(z3, model, state.symbol),
            "side": _z3_model_value(z3, model, state.side),
            "venue": _z3_model_value(z3, model, state.venue),
            "venue_type": vtype,
            "order_type": _z3_model_value(z3, model, state.order_type),
            "quantity": qty,
            "limit_price": lmt,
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
) -> tuple[str, Optional[dict[str, Any]], float]:
    t0 = time.perf_counter()
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(state.domain)
    solver.add(formula)
    res = solver.check()
    elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
    if res == z3.unsat:
        return "unsat", None, elapsed
    if res == z3.sat:
        return "sat", _extract_witness(z3, solver.model(), state), elapsed
    return "unknown", None, elapsed


def prove_policy_smt(
    policy: RiskPolicy,
    *,
    baseline_policy: Optional[RiskPolicy] = None,
    timeout_ms: int = 5000,
) -> SMTProofReport:
    """Formally prove 5 RiskPolicy + clearfills.rule/v1 AST theorems using the Z3 SMT solver."""
    z3 = _require_z3()
    t_start = time.perf_counter()

    policies = [policy] + ([baseline_policy] if baseline_policy is not None else [])
    state = _build_symbolic_state(z3, policies)
    policy_ok, meta = encode_policy_approved(z3, state, policy)

    theorems: list[SMTTheoremResult] = []

    # SMT-01: NO_MARKET_ORDER_APPROVED
    res1, model1, ms1 = _run_solver_check(
        z3,
        state,
        z3.And(policy_ok, state.order_type == z3.StringVal("MARKET")),
        timeout_ms=timeout_ms,
    )
    if res1 == "unsat":
        theorems.append(
            SMTTheoremResult(
                id="SMT-01",
                name="NO_MARKET_ORDER_APPROVED",
                goal="unsat",
                solver_result="unsat",
                passed=True,
                detail="Proved unsat over all possible orders/portfolios: no order with order_type=='MARKET' can be approved.",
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
                    "Falsified: policy (or a sleeve override) permits approving a MARKET order."
                    if res1 == "sat"
                    else "Z3 solver returned unknown within timeout."
                ),
                elapsed_ms=ms1,
                counterexample=model1,
            )
        )

    # SMT-02: NOTIONAL_BOUNDED_BY_CAP
    res2, model2, ms2 = _run_solver_check(
        z3,
        state,
        z3.And(policy_ok, state.notional_usd > meta["eff_max_notional"]),
        timeout_ms=timeout_ms,
    )
    if res2 == "unsat":
        sleeve_note = f" (honoring {len(policy.sleeves)} sleeve override(s))" if policy.sleeves else ""
        theorems.append(
            SMTTheoremResult(
                id="SMT-02",
                name="NOTIONAL_BOUNDED_BY_CAP",
                goal="unsat",
                solver_result="unsat",
                passed=True,
                detail=(
                    f"Proved unsat over all possible orders/portfolios: no approved order exceeds "
                    f"effective max_order_notional_usd (${policy.max_order_notional_usd:,.2f}{sleeve_note})."
                ),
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
                    "Falsified: found approved order exceeding effective notional cap."
                    if res2 == "sat"
                    else "Z3 solver returned unknown within timeout."
                ),
                elapsed_ms=ms2,
                counterexample=model2,
            )
        )

    # SMT-03: NO_UNSTOPPED_ACTIVE_BUY
    non_exempt_equity_buy_no_stop = z3.And(
        policy_ok,
        state.venue_type == z3.StringVal("EQUITY"),
        z3.Not(meta["is_pm"]),
        state.side == z3.StringVal("BUY"),
        z3.Not(state.has_stop_price),
        z3.Not(meta["in_stop_exempt_sleeve"]),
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
                detail="Proved unsat over all non-exempt equity BUY orders: stop-loss is strictly mandatory.",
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
                    "Falsified: non-exempt equity BUY order without stop_price can be approved (require_stop_loss=False)."
                    if res3 == "sat"
                    else "Z3 solver returned unknown within timeout."
                ),
                elapsed_ms=ms3,
                counterexample=model3,
            )
        )

    # SMT-04: MONOTONE_TIGHTEN_ONLY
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
        baseline_ok, _ = encode_policy_approved(z3, state, baseline_policy)
        res4, model4, ms4 = _run_solver_check(
            z3,
            state,
            z3.And(policy_ok, z3.Not(baseline_ok)),
            timeout_ms=timeout_ms,
        )
        if res4 == "unsat":
            theorems.append(
                SMTTheoremResult(
                    id="SMT-04",
                    name="MONOTONE_TIGHTEN_ONLY",
                    goal="unsat",
                    solver_result="unsat",
                    passed=True,
                    detail="Proved unsat: every order/portfolio approved by policy is also approved by baseline_policy.",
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
                        "Falsified (policy loosened): counterexample is approved by new policy but rejected by baseline_policy."
                        if res4 == "sat"
                        else "Z3 solver returned unknown within timeout."
                    ),
                    elapsed_ms=ms4,
                    counterexample=model4,
                )
            )

    # SMT-05: NON_VACUOUS_POLICY
    res5, model5, ms5 = _run_solver_check(
        z3,
        state,
        policy_ok,
        timeout_ms=timeout_ms,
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
                detail=f"Proved sat: at least one valid order satisfies policy + all composable_rules (witness: {sym}{n_str}).",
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
                    "Falsified (vacuous / overblocking contradiction): no valid order can ever satisfy policy + composable_rules."
                    if res5 == "unsat"
                    else "Z3 solver returned unknown within timeout."
                ),
                elapsed_ms=ms5,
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
    "SMTProofReport",
    "SMTTheoremResult",
    "SMT_PROOF_SCOPE",
    "encode_policy_approved",
    "is_z3_available",
    "prove_policy_smt",
]
